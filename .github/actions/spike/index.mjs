// Spike: what the GitHub cache service does when stoop's own cache backend talks to it.
// Every measurement is one `SPIKE {json}` line so the logs can be parsed afterwards.
import {spawn} from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const input = (name) => process.env[`INPUT_${name.toUpperCase()}`] ?? '';
const phase = input('phase');
const temp = process.env.RUNNER_TEMP || os.tmpdir();
const run = process.env.GITHUB_RUN_ID ?? 'local';
const out = (data) => console.log(`SPIKE ${JSON.stringify({phase, os: process.platform, arch: process.arch, ...data})}`);
const now = () => Number(process.hrtime.bigint() / 1000n) / 1000;
const stats = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return {n: sorted.length, min: sorted[0], p50: at(0.5), p95: at(0.95), max: sorted[sorted.length - 1]};
};

async function backend() {
  const {cacheBackend} = await import('../../../action/src/lib/cache-backend.js');
  return cacheBackend();
}

function blob(dir, mib) {
  fs.rmSync(dir, {recursive: true, force: true});
  fs.mkdirSync(dir, {recursive: true});
  const fd = fs.openSync(path.join(dir, 'blob'), 'w');
  const chunk = Buffer.alloc(4 * 1024 * 1024);
  for (let written = 0; written < mib * 1024 * 1024; written += chunk.length) {
    crypto.randomFillSync(chunk);
    fs.writeSync(fd, chunk, 0, Math.min(chunk.length, mib * 1024 * 1024 - written));
  }
  fs.closeSync(fd);
}

async function timed(label, fn) {
  const start = now();
  try {
    const value = await fn();
    return {label, ms: now() - start, value};
  } catch (error) {
    return {label, ms: now() - start, error: `${error?.constructor?.name}: ${String(error?.message ?? error).slice(0, 300)}`};
  }
}

async function rest(method, route, token) {
  const response = await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/${route}`, {
    method,
    headers: {authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28'},
  });
  const text = await response.text();
  return {status: response.status, body: text.slice(0, 400)};
}

async function lifecycle() {
  const mib = Number(input('size_mib') || '1');
  const dir = path.join(temp, `spike-${mib}`);
  const key = `spike-${run}-${mib}`;
  const keys = {key, prefix: key};
  const b = await backend();
  blob(dir, mib);
  const save = await timed('save', () => b.save([dir], key));
  out({step: 'save', mib, key, ms: save.ms, id: save.value, error: save.error, mibPerSecond: mib / (save.ms / 1000)});
  const probe = await timed('probe', () => b.resolve(keys, [dir]));
  out({step: 'probe-after-save', hit: Boolean(probe.value), ms: probe.ms, error: probe.error, matchedKey: probe.value?.key});
  const file = path.join(temp, `spike-${mib}.tar`);
  const download = await timed('restore', async () => {
    const hit = await b.resolve(keys, [dir]);
    if (!hit) throw new Error('miss');
    await b.download(hit.location, file, {maxBytes: 2 * 1024 ** 3, timeoutMs: 600000});
    return fs.statSync(file).size;
  });
  out({step: 'restore', mib, ms: download.ms, archiveBytes: download.value, error: download.error, mibPerSecond: mib / (download.ms / 1000)});
  const token = input('token');
  const deleted = await timed('evict', () => rest('DELETE', `actions/caches?key=${encodeURIComponent(key)}`, token));
  out({step: 'evict', ms: deleted.ms, result: deleted.value, error: deleted.error});
  const evictedAt = now();
  let polls = 0;
  let missAfter = null;
  while (now() - evictedAt < 180000) {
    polls += 1;
    const again = await b.resolve(keys, [dir]).catch((error) => ({error: String(error)}));
    if (!again) {
      missAfter = now() - evictedAt;
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  out({step: 'probe-after-evict', missAfterMs: missAfter, polls});
  // The decision the invariant asks for: a record exists, its outputs are gone, so the command runs.
  const decision = (await b.resolve(keys, [dir]).catch(() => null)) ? 'skip' : 'run';
  out({step: 'decision', decision});
}

async function probes() {
  const dir = path.join(temp, 'spike-probes');
  const key = `spike-${run}-probes`;
  const keys = {key, prefix: key};
  const b = await backend();
  blob(dir, 1);
  await b.save([dir], key);
  const sequential = async (k) => {
    const times = [];
    for (let i = 0; i < 20; i += 1) {
      const start = now();
      await b.resolve(k(i), [dir]);
      times.push(now() - start);
    }
    return times;
  };
  out({step: 'sequential-hit-ms', ...stats(await sequential(() => keys))});
  out({step: 'sequential-miss-ms', ...stats(await sequential((i) => ({key: `${key}-absent-${i}`, prefix: `${key}-absent-${i}`})))});
  const start = now();
  const results = await Promise.all(Array.from({length: 20}, async () => {
    const t = now();
    const hit = await b.resolve(keys, [dir]).catch((error) => ({error: String(error)}));
    return {ms: now() - t, hit: Boolean(hit) && !hit.error, error: hit?.error};
  }));
  out({step: 'parallel-20', wallMs: now() - start, hits: results.filter((r) => r.hit).length, errors: results.filter((r) => r.error).map((r) => r.error.slice(0, 120)), ...stats(results.map((r) => r.ms))});
  const done = await rest('DELETE', `actions/caches?key=${encodeURIComponent(key)}`, input('token'));
  out({step: 'cleanup', result: done});
}

async function usage() {
  const token = input('token');
  for (const route of ['actions/cache/usage', 'actions/cache/retention-limit', 'actions/cache/storage-limit']) {
    out({step: route, ...(await rest('GET', route, token))});
  }
}

async function mode() {
  const b = await backend();
  const dir = path.join(temp, 'spike-mode');
  const savedKey = `spike-${run}-mode`;
  const own = process.env.GITHUB_JOB === 'mode-write' ? savedKey : `spike-${run}-mode-${process.env.GITHUB_JOB}`;
  blob(dir, 1);
  out({step: 'env', ACTIONS_CACHE_MODE: process.env.ACTIONS_CACHE_MODE ?? '(unset)', event: process.env.GITHUB_EVENT_NAME, ref: process.env.GITHUB_REF});
  const probe = await timed('probe', () => b.resolve({key: savedKey, prefix: savedKey}, [dir]));
  out({step: 'probe-existing', hit: Boolean(probe.value), error: probe.error, ms: probe.ms});
  const save = await timed('save', () => b.save([dir], own));
  out({step: 'save-own', id: save.value, error: save.error, ms: save.ms});
  const after = await timed('probe', () => b.resolve({key: own, prefix: own}, [dir]));
  out({step: 'probe-own-after-save', hit: Boolean(after.value), error: after.error});
}

async function sidecarStart() {
  const portFile = path.join(temp, 'sidecar.port');
  fs.rmSync(portFile, {force: true});
  const script = `
    const http = require('node:http'); const fs = require('node:fs');
    const born = Date.now();
    const server = http.createServer((req, res) => { res.end(JSON.stringify({pid: process.pid, uptimeMs: Date.now() - born})); });
    server.listen(0, '127.0.0.1', () => fs.writeFileSync(process.argv[1], String(server.address().port)));
  `;
  const child = spawn(process.execPath, ['-e', script, portFile], {detached: true, stdio: 'ignore', windowsHide: true});
  child.unref();
  const start = now();
  while (!fs.existsSync(portFile) && now() - start < 10000) await new Promise((resolve) => setTimeout(resolve, 50));
  out({step: 'started', pid: child.pid, listening: fs.existsSync(portFile), startMs: now() - start});
  if (process.env.GITHUB_STATE) fs.appendFileSync(process.env.GITHUB_STATE, `sidecar_pid=${child.pid}\n`);
}

async function sidecarCall() {
  const portFile = path.join(temp, 'sidecar.port');
  const port = fs.existsSync(portFile) ? fs.readFileSync(portFile, 'utf8') : null;
  if (!port) return out({step: 'call', alive: false, reason: 'no port file'});
  const result = await new Promise((resolve) => {
    const req = http.get({host: '127.0.0.1', port, path: '/ping', timeout: 3000}, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => resolve({alive: true, body}));
    });
    req.on('error', (error) => resolve({alive: false, reason: String(error.code ?? error)}));
    req.on('timeout', () => { req.destroy(); resolve({alive: false, reason: 'timeout'}); });
  });
  out({step: 'call', ...result});
}

async function scope() {
  const b = await backend();
  const dir = path.join(temp, 'spike-scope');
  const key = `spike-scope-${input('tag')}`;
  blob(dir, 1);
  out({step: 'env', ACTIONS_CACHE_MODE: process.env.ACTIONS_CACHE_MODE ?? '(unset)', event: process.env.GITHUB_EVENT_NAME, ref: process.env.GITHUB_REF, attempt: process.env.GITHUB_RUN_ATTEMPT, pr: process.env.GITHUB_REF_NAME});
  const probe = await timed('probe', () => b.resolve({key, prefix: key}, [dir]));
  out({step: 'probe', key, hit: Boolean(probe.value), error: probe.error, ms: probe.ms});
  if (!probe.value) {
    const save = await timed('save', () => b.save([dir], key));
    out({step: 'save', key, id: save.value, error: save.error});
  }
}

const phases = {scope, lifecycle, probes, usage, mode, 'sidecar-start': sidecarStart, 'sidecar-call': sidecarCall};
if (!phases[phase]) throw new Error(`unknown phase ${phase}`);
await phases[phase]();
