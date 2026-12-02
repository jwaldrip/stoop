import * as core from '@actions/core';
import {readFile} from 'node:fs/promises';
import path from 'node:path';

const STALE_MS = 2 * 24 * 60 * 60 * 1000;
const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/;
const NATIVE_KEY = /^stoop-(\d+\.\d+\.\d+)-(Linux|macOS|Windows)-(X64|ARM64)-([A-Za-z0-9_-]{1,128})\.(\d+)-(\d+)$(?![\s\S])/;
const LEGACY_KEY = /^stoop-v(\d+\.\d+\.\d+)-[A-Za-z0-9_-]+-\d+-\d+$(?![\s\S])/;

function versionParts(version) {
  const match = typeof version === 'string' && SEMVER.exec(version);
  const parts = match && match.slice(1).map(Number);
  return parts && parts.every(Number.isSafeInteger) ? parts : null;
}

function compareVersions(a, b) {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/** Return cache IDs to delete, without deleting any entries whose identity or age is ambiguous. */
export function planPrune(entries, {version, defaultBranch, keep = 2, now = Date.now()}) {
  const current = versionParts(version);
  if (!current) throw new Error('the action release has no valid version');
  if (typeof defaultBranch !== 'string' || !defaultBranch) throw new Error('repository has no default branch');
  if (!Number.isSafeInteger(keep) || keep < 0) throw new Error('keep must be a nonnegative integer');
  if (!Array.isArray(entries) || !Number.isFinite(now)) throw new Error('invalid cache inventory');
  const remove = new Set();
  const groups = new Map();
  const mainRef = `refs/heads/${defaultBranch}`;
  for (const entry of entries) {
    if (!entry || !Number.isSafeInteger(entry.id) || entry.id <= 0 || typeof entry.key !== 'string') continue;
    const native = NATIVE_KEY.exec(entry.key);
    const legacy = native ? null : LEGACY_KEY.exec(entry.key);
    const parts = versionParts(native?.[1] ?? legacy?.[1]);
    if (!parts) continue;
    if (compareVersions(parts, current) < 0) {
      remove.add(entry.id);
      continue;
    }
    if (typeof entry.ref !== 'string' || !entry.ref.startsWith('refs/')) continue;
    const created = Date.parse(entry.created_at);
    if (entry.ref !== mainRef) {
      const lastUsed = Date.parse(entry.last_accessed_at ?? entry.created_at);
      if (Number.isFinite(lastUsed) && lastUsed < now - STALE_MS) remove.add(entry.id);
      continue;
    }
    if (!native) continue;
    const group = native.slice(1, 5).join('/');
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push({id: entry.id, created});
  }
  for (const group of groups.values()) {
    if (group.some((entry) => !Number.isFinite(entry.created))) continue;
    group.sort((a, b) => b.created - a.created || b.id - a.id);
    for (const entry of group.slice(keep)) remove.add(entry.id);
  }
  return [...remove].sort((a, b) => a - b);
}

async function request(url, token, method = 'GET', fetcher = fetch) {
  const response = await fetcher(url, {method, signal: AbortSignal.timeout(30000), headers: {
    accept: 'application/vnd.github+json', authorization: `Bearer ${token}`,
    'x-github-api-version': '2022-11-28',
  }});
  if (!response.ok) throw new Error(`GitHub API ${method} failed with HTTP ${response.status}`);
  return method === 'DELETE' ? undefined : response.json();
}

/** List the whole inventory before deciding or deleting anything. */
export async function pruneCaches({api, repository, token, version, keep, dryRun, now = Date.now(), fetcher = fetch}) {
  const match = /^([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+)$(?![\s\S])/.exec(repository ?? '');
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('invalid GITHUB_REPOSITORY');
  if (!token) throw new Error('token is required');
  const base = `${api.replace(/\/$/, '')}/repos/${repository}`;
  const repo = await request(base, token, 'GET', fetcher);
  const entries = [];
  for (let page = 1; ; page++) {
    const response = await request(`${base}/actions/caches?per_page=100&page=${page}`, token, 'GET', fetcher);
    if (!response || !Array.isArray(response.actions_caches)) throw new Error('invalid cache inventory response');
    entries.push(...response.actions_caches);
    if (response.actions_caches.length < 100) break;
  }
  const ids = planPrune(entries, {version, defaultBranch: repo?.default_branch, keep, now});
  let failures = 0;
  for (const id of ids) {
    if (dryRun) {
      console.log(`stoop cache prune: would delete ${id}`);
      continue;
    }
    try {
      await request(`${base}/actions/caches/${id}`, token, 'DELETE', fetcher);
      console.log(`stoop cache prune: deleted ${id}`);
    } catch (error) {
      failures++;
      core.warning(`stoop cache prune: could not delete ${id}: ${error.message}`);
    }
  }
  if (failures) throw new Error(`could not delete ${failures} cache(s)`);
  console.log(`stoop cache prune: ${dryRun ? 'would delete' : 'deleted'} ${ids.length} cache(s)`);
  return ids;
}

async function main() {
  const rawKeep = core.getInput('keep') || '2';
  if (!/^\d+$(?![\s\S])/.test(rawKeep) || !Number.isSafeInteger(Number(rawKeep))) throw new Error('keep must be a nonnegative integer');
  const dryRun = core.getInput('dry-run') || 'false';
  if (dryRun !== 'true' && dryRun !== 'false') throw new Error('dry-run must be true or false');
  const manifest = JSON.parse(await readFile(path.resolve(__dirname, '../../action/release.json'), 'utf8'));
  await pruneCaches({api: process.env.GITHUB_API_URL || 'https://api.github.com', repository: process.env.GITHUB_REPOSITORY,
    token: core.getInput('token'), version: manifest.version, keep: Number(rawKeep), dryRun: dryRun === 'true'});
}

if (typeof require !== 'undefined' && require.main === module) {
  main().catch((error) => core.setFailed(`stoop cache prune: ${error.message}`));
}
