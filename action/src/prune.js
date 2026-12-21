import * as core from '@actions/core';
import {readFile} from 'node:fs/promises';
import path from 'node:path';
import {releaseGeneration} from './lib/release.js';

const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/;
const NATIVE_KEY = /^(?<prefix>stoop(?:-(?<version>\d+\.\d+\.\d+)|\.(?<generation>g[0-9a-f]{16}))-(?:Linux|macOS|Windows)-(?:X86|X64|ARM|ARM64)-[A-Za-z0-9_-]{1,128}\.)\d+-\d+$(?![\s\S])/;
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

/** Return cache IDs to delete, with non-default refs before the default branch. */
export function planPrune(entries, {version, defaultBranch, keep = 2, keepRefs = 1, staleRefs = new Set()}) {
  const current = versionParts(version);
  if (!current) throw new Error('the action release has no valid version');
  if (typeof defaultBranch !== 'string' || !defaultBranch) throw new Error('repository has no default branch');
  if (!Number.isSafeInteger(keep) || keep < 0) throw new Error('keep must be a nonnegative integer');
  if (!Number.isSafeInteger(keepRefs) || keepRefs < 0) throw new Error('keep-refs must be a nonnegative integer');
  if (!Array.isArray(entries) || !(staleRefs instanceof Set)) throw new Error('invalid cache inventory');
  const remove = new Map();
  const groups = new Map();
  const mainRef = `refs/heads/${defaultBranch}`;
  for (const entry of entries) {
    if (!entry || !Number.isSafeInteger(entry.id) || entry.id <= 0 || typeof entry.key !== 'string') continue;
    const native = NATIVE_KEY.exec(entry.key)?.groups;
    const parts = versionParts(native ? native.version : LEGACY_KEY.exec(entry.key)?.[1]);
    if ((!parts && !native?.generation) || typeof entry.ref !== 'string' || !entry.ref.startsWith('refs/')) continue;
    // Generations have no ordering. Only versioned keys can be obsolete by release number.
    if ((parts && compareVersions(parts, current) < 0) || (entry.ref !== mainRef && staleRefs.has(entry.ref))) {
      remove.set(entry.id, entry.ref);
      continue;
    }
    if (!native) continue;
    const groupKey = JSON.stringify([native.prefix, entry.ref]);
    if (!groups.has(groupKey)) groups.set(groupKey, {ref: entry.ref, entries: []});
    groups.get(groupKey).entries.push({id: entry.id, created: Date.parse(entry.created_at)});
  }
  for (const group of groups.values()) {
    if (group.entries.some((entry) => !Number.isFinite(entry.created))) continue;
    group.entries.sort((a, b) => b.created - a.created || b.id - a.id);
    for (const entry of group.entries.slice(group.ref === mainRef ? keep : keepRefs)) {
      remove.set(entry.id, group.ref);
    }
  }
  return [...remove].sort(([aId, aRef], [bId, bRef]) =>
    Number(aRef === mainRef) - Number(bRef === mainRef) || aId - bId).map(([id]) => id);
}

async function request(url, token, method = 'GET', fetcher = fetch) {
  const response = await fetcher(url, {method, signal: AbortSignal.timeout(30000), headers: {
    accept: 'application/vnd.github+json', authorization: `Bearer ${token}`,
    'x-github-api-version': '2022-11-28',
  }});
  if (!response.ok) throw new Error(`GitHub API ${method} failed with HTTP ${response.status}`);
  return method === 'DELETE' ? undefined : response.json();
}

async function listPages(url, token, fetcher) {
  const result = [];
  for (let page = 1; ; page++) {
    const items = await request(`${url}${url.includes('?') ? '&' : '?'}per_page=100&page=${page}`, token, 'GET', fetcher);
    if (!Array.isArray(items)) throw new Error('invalid ref inventory response');
    result.push(...items);
    if (items.length < 100) return result;
  }
}

/** Missing branches and closed pull requests are stale; a branch behind main is already merged. */
async function findStaleRefs(entries, base, owner, defaultBranch, token, fetcher) {
  const mainRef = `refs/heads/${defaultBranch}`;
  const refs = new Set(entries.filter((entry) => typeof entry?.key === 'string'
    && (NATIVE_KEY.test(entry.key) || LEGACY_KEY.test(entry.key))
    && typeof entry.ref === 'string' && entry.ref !== mainRef).map((entry) => entry.ref));
  const branchRefs = [...refs].filter((ref) => ref.startsWith('refs/heads/') && ref.length > 'refs/heads/'.length);
  const pullRefs = [...refs].map((ref) => [ref, /^refs\/pull\/([1-9]\d*)\/(?:head|merge)$(?![\s\S])/.exec(ref)])
    .filter(([, match]) => match);
  const stale = new Set();
  if (branchRefs.length) {
    const branches = await listPages(`${base}/branches`, token, fetcher);
    if (branches.some((branch) => typeof branch?.name !== 'string' || !branch.name)) throw new Error('invalid branch inventory');
    const active = new Map(branches.map((branch) => [branch.name, branch]));
    for (const ref of branchRefs) {
      const branch = ref.slice('refs/heads/'.length);
      if (!active.has(branch)) {
        stale.add(ref);
        continue;
      }
      const comparison = await request(`${base}/compare/${encodeURIComponent(defaultBranch)}...${encodeURIComponent(branch)}`, token, 'GET', fetcher);
      if (comparison?.status === 'behind' || comparison?.status === 'identical') stale.add(ref);
      else if (comparison?.status === 'ahead' || comparison?.status === 'diverged') {
        const sha = active.get(branch)?.commit?.sha;
        if (typeof sha !== 'string' || !sha) throw new Error('branch inventory has no head commit');
        const head = encodeURIComponent(`${owner}:${branch}`);
        const closed = await listPages(`${base}/pulls?state=closed&head=${head}`, token, fetcher);
        if (closed.some((pull) => pull?.merged_at && pull?.head?.sha === sha && pull?.base?.ref === defaultBranch)) stale.add(ref);
      } else throw new Error('invalid branch comparison');
    }
  }
  if (pullRefs.length) {
    const pulls = await listPages(`${base}/pulls?state=open`, token, fetcher);
    if (pulls.some((pull) => !Number.isSafeInteger(pull?.number) || pull.number <= 0)) throw new Error('invalid pull request inventory');
    const active = new Set(pulls.map((pull) => String(pull.number)));
    for (const [ref, match] of pullRefs) if (!active.has(match[1])) stale.add(ref);
  }
  return stale;
}

/** List the whole inventory before deciding or deleting anything. */
export async function pruneCaches({api, repository, token, version, keep, keepRefs, dryRun, fetcher = fetch}) {
  const match = /^([A-Za-z0-9][A-Za-z0-9-]*)\/([A-Za-z0-9_.-]+)$(?![\s\S])/.exec(repository ?? '');
  if (!match || match[2] === '.' || match[2] === '..') throw new Error('invalid GITHUB_REPOSITORY');
  if (!token) throw new Error('token is required');
  const base = `${api.replace(/\/$/, '')}/repos/${repository}`;
  const repo = await request(base, token, 'GET', fetcher);
  planPrune([], {version, defaultBranch: repo?.default_branch, keep, keepRefs});
  const entries = [];
  for (let page = 1; ; page++) {
    const response = await request(`${base}/actions/caches?per_page=100&page=${page}`, token, 'GET', fetcher);
    if (!response || !Array.isArray(response.actions_caches)) throw new Error('invalid cache inventory response');
    entries.push(...response.actions_caches);
    if (response.actions_caches.length < 100) break;
  }
  const staleRefs = await findStaleRefs(entries, base, match[1], repo?.default_branch, token, fetcher);
  const ids = planPrune(entries, {version, defaultBranch: repo?.default_branch, keep, keepRefs, staleRefs});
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
  const count = (name, fallback) => {
    const raw = core.getInput(name) || fallback;
    if (!/^\d+$(?![\s\S])/.test(raw) || !Number.isSafeInteger(Number(raw))) {
      throw new Error(`${name} must be a nonnegative integer`);
    }
    return Number(raw);
  };
  const dryRun = core.getInput('dry-run') || 'false';
  if (dryRun !== 'true' && dryRun !== 'false') throw new Error('dry-run must be true or false');
  const manifest = JSON.parse(await readFile(path.resolve(__dirname, '../../action/release.json'), 'utf8'));
  releaseGeneration(manifest);
  await pruneCaches({api: process.env.GITHUB_API_URL || 'https://api.github.com', repository: process.env.GITHUB_REPOSITORY,
    token: core.getInput('token'), version: manifest.version, keep: count('keep', '2'),
    keepRefs: count('keep-refs', '1'), dryRun: dryRun === 'true'});
}

if (typeof require !== 'undefined' && require.main === module) {
  main().catch((error) => core.setFailed(`stoop cache prune: ${error.message}`));
}
