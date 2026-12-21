import {createHash} from 'node:crypto';

const ENDPOINT = 'https://reports.stoop.build/v1/runs';
const CLAIM_ORIGIN = 'https://metrics.stoop.build';
const MAX_RECORD_BYTES = 256 * 1024;
const badgeKeys = ['as_of', 'jobs', 'net_saved_ms'];
const MAX_TIME = 4_320_000_000_000;
const MAX_COUNT = 1_000_000;
const events = new Set(['push', 'pull_request', 'pull_request_target', 'merge_group', 'schedule', 'workflow_dispatch']);
const conclusions = new Set(['success', 'failure', 'cancelled', 'timed_out', 'skipped', 'neutral', 'action_required', 'startup_failure']);
const decisions = new Set(['run', 'skip', 'early', 'unknown']);
const savingsKeys = ['realized_ms', 'planner_ms', 'post_launch_ms', 'projected_ms', 'overlap_commands', 'unknown', 'unverified', 'conflicts'];
const outcomeKeys = ['full', 'stooped', 'mixed', 'not_launched', 'other'];
const ratesV2 = new Map([
  ['github-linux-x64', 6000], ['github-linux-arm64', 5000], ['github-linux-slim', 2000],
  ['github-windows-x64', 10000], ['github-windows-arm64', 10000], ['github-macos', 62000],
  ['namespace-linux-amd64-2x4', 2000], ['namespace-linux-amd64-4x8', 4000], ['namespace-linux-amd64-8x16', 8000],
]);

function number(value, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 0 || value > max) throw new Error('invalid hosted measurement');
  return value;
}
function positive(value, max) {
  const n = number(value, max);
  if (!n) throw new Error('invalid hosted identity');
  return n;
}
function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)) throw new Error('invalid run time');
  const ms = Date.parse(value);
  if (!Number.isSafeInteger(ms) || ms < 0 || new Date(ms).toISOString() !== value.replace('Z', '.000Z')) throw new Error('invalid run time');
  return ms / 1000;
}
function add(a, b, max) { return number(a + b, max); }
function nullableTime(value) { return value == null ? null : number(value, MAX_TIME); }

// The local summary and the hosted ledger must agree on older, incomplete logs.
// `failed` overlaps these decisions, so it cannot be added to their count.
const executed = ['ran', 'recorded', 'unrecorded', 'would_skip', 'would_skip_failed', 'untraced', 'plain', 'off'];
export function executions(t) {
  if (t.commands == null) return 0;
  const remaining = number(t.commands) - number(t.skipped ?? 0) - number(t.exited_early ?? 0);
  if (remaining < 0) throw new Error('invalid execution counts');
  if (t.skipped != null && t.exited_early != null) return remaining;
  let known = 0;
  for (const key of executed) {
    known += number(t[key] ?? 0);
    if (known > remaining) throw new Error('invalid execution counts');
  }
  return known;
}

const comparisonKeys = ['without_ms', 'with_ms', 'matched', 'unmatched'];
export function comparisonOf(report) {
  if (!Object.hasOwn(report, 'comparison')) return undefined;
  const pair = report.comparison;
  if (pair === null || typeof pair !== 'object' || Array.isArray(pair) ||
      Object.keys(pair).length !== comparisonKeys.length || !comparisonKeys.every((key) => Object.hasOwn(pair, key))) throw new Error('invalid hosted comparison');
  for (const key of comparisonKeys) number(pair[key], key.endsWith('_ms') ? MAX_TIME : MAX_COUNT);
  if ((pair.matched === 0 && (pair.without_ms !== 0 || pair.with_ms !== 0)) ||
      pair.with_ms > pair.without_ms || pair.without_ms - pair.with_ms !== report.savings?.realized_ms) throw new Error('inconsistent hosted comparison');
  return pair;
}

function breakdownOf(report, totals, visibility) {
  const outcomes = report.outcomes;
  if (!outcomes || typeof outcomes !== 'object' || Array.isArray(outcomes)) throw new Error('invalid hosted outcomes');
  const jobs = {};
  for (const key of outcomeKeys) jobs[key] = number(outcomes[key], MAX_COUNT);
  const classified = jobs.full + jobs.stooped + jobs.mixed;
  // GitHub may show a not-run row for a job the planner omitted.
  const overlap = totals.jobs - classified - jobs.other;
  if (classified > totals.tracked || jobs.full > totals.ran || jobs.stooped + jobs.mixed > totals.skipped + totals.exited_early ||
      overlap < 0 || overlap > Math.min(totals.not_run, jobs.not_launched) ||
      (report.savings.planner_ms > 0 && !jobs.not_launched)) throw new Error('inconsistent hosted outcomes');

  const cost = report.savings.cost;
  const rows = Object.hasOwn(cost, 'classes') ? cost.classes : [];
  if (!Array.isArray(rows)) throw new Error('invalid hosted classes');
  const classes = [];
  let previous = '';
  let ms = 0, micros = 0;
  for (const row of rows) {
    const id = row?.class;
    let rate = ratesV2.get(id);
    if (rate === undefined || id <= previous) throw new Error('invalid hosted runner class');
    previous = id;
    if (id.startsWith('github-')) {
      // A private report can cover a public repository. All GitHub rows in
      // an attempt must agree even when the input lacks a visibility field.
      const pricedAs = row.usd_micros_per_minute === 0 ? 'public' : 'private';
      if (visibility != null && visibility !== pricedAs) throw new Error('inconsistent hosted runner visibility');
      visibility = pricedAs;
      if (pricedAs === 'public') rate = 0;
    }
    const realized = number(row.realized_ms, MAX_TIME);
    const amount = Number(BigInt(realized) * BigInt(rate) / 60000n);
    if (row.usd_micros_per_minute !== rate || row.usd_micros !== amount) throw new Error('invalid hosted runner price');
    // Local reports include observed runners with no savings and projections.
    if (!realized) continue;
    ms += realized;
    micros += amount;
    classes.push({class: id, usd_micros_per_minute: rate, realized_ms: realized, usd_micros: amount});
  }
  if (ms !== cost.priced_ms || micros !== cost.usd_micros) throw new Error('inconsistent hosted runner costs');
  return classes.length ? {jobs, classes} : {jobs};
}

// Both ref namespaces must be readable; an error is not evidence that a ref is absent.
export async function resolvePushRef(metadata, repo, api) {
  if (metadata.event !== 'push' || typeof metadata.head_branch !== 'string' ||
      !metadata.head_branch || metadata.head_branch.length > 1024 || /[\u0000-\u001f\u007f]/.test(metadata.head_branch)) return 'other';
  const name = metadata.head_branch;
  try {
    const find = async (kind) => {
      const pages = await api(`repos/${repo}/git/matching-refs/${kind}/${encodeURIComponent(name)}`, true);
      if (!Array.isArray(pages) || !pages.every(Array.isArray)) throw new Error('invalid refs');
      return pages.flat().filter((ref) => ref?.ref === `refs/${kind}/${name}`);
    };
    const [heads, tags] = await Promise.all([find('heads'), find('tags')]);
    if (heads.length + tags.length !== 1) return 'other';
    const ref = (heads[0] || tags[0]).object;
    if (!ref || typeof ref.sha !== 'string' || !/^[a-f0-9]{40}$/.test(ref.sha)) return 'other';
    if (heads.length) {
      if (ref.type !== 'commit') return 'other';
      if (ref.sha === metadata.head_sha) return 'branch';
      if (!/^[a-f0-9]{40}$/.test(metadata.head_sha)) return 'other';
      const comparison = await api(`repos/${repo}/compare/${metadata.head_sha}...${ref.sha}`);
      return comparison?.status === 'ahead' && comparison.base_commit?.sha === metadata.head_sha &&
        comparison.merge_base_commit?.sha === metadata.head_sha ? 'branch' : 'other';
    }
    if (ref.type === 'commit') return ref.sha === metadata.head_sha ? 'tag' : 'other';
    if (ref.type !== 'tag') return 'other';
    const tag = await api(`repos/${repo}/git/tags/${ref.sha}`);
    return tag?.object?.type === 'commit' && tag.object.sha === metadata.head_sha ? 'tag' : 'other';
  } catch {
    return 'other';
  }
}

// Project only counters and fixed enums. No job metadata or raw command keys are copied.
export function hostedRecord({document, metadata, repoId, mode, repoVisibility, includeCommands, pushRefKind = 'other'}) {
  if (!['public', 'private'].includes(mode) || !Number.isSafeInteger(repoId) || repoId < 1 ||
      document?.schema !== 'stoop.ci.report/1' || !Array.isArray(document.runs) || document.runs.length !== 1) throw new Error('invalid hosted report');
  const report = document.runs[0];
  const visibility = repoVisibility === 'internal' ? 'private' : repoVisibility ?? report.visibility;
  if ((report.visibility != null && (!['public', 'private'].includes(report.visibility) || report.visibility !== visibility)) ||
      (mode === 'public' && visibility != null && visibility !== 'public')) throw new Error('visibility mismatch');
  const run = {
    id: positive(metadata.id), attempt: positive(metadata.run_attempt, 10000), workflow_id: positive(metadata.workflow_id),
    head_sha: metadata.head_sha, event: events.has(metadata.event) ? metadata.event : 'other', ref_kind: 'other', pr_number: null,
    started_at: timestamp(metadata.run_started_at), updated_at: timestamp(metadata.updated_at),
    conclusion: conclusions.has(metadata.conclusion) ? metadata.conclusion : 'other',
  };
  if (!/^[a-f0-9]{40}$/.test(run.head_sha) || run.updated_at < run.started_at ||
      report.id !== run.id || report.attempt !== run.attempt || report.sha !== run.head_sha) throw new Error('run identity mismatch');
  const pr = Array.isArray(metadata.pull_requests) && metadata.pull_requests.length === 1 ? metadata.pull_requests[0]?.number : null;
  const branch = typeof metadata.head_branch === 'string' ? metadata.head_branch : '';
  const queue = /^gh-readonly-queue\/.+\/pr-([1-9]\d*)-[A-Za-z0-9]+$/.exec(branch);
  if (metadata.event === 'merge_group') {
    run.ref_kind = 'merge_queue';
    if (queue && Number.isSafeInteger(Number(queue[1]))) run.pr_number = positive(Number(queue[1]));
  } else if (metadata.event === 'pull_request' || metadata.event === 'pull_request_target') {
    run.ref_kind = 'pull_request';
    if (Number.isSafeInteger(pr) && pr > 0) run.pr_number = pr;
  } else if (metadata.event === 'push' && ['branch', 'tag'].includes(pushRefKind)) run.ref_kind = pushRefKind;
  if (!Array.isArray(report.jobs) || report.jobs.length > 10000) throw new Error('invalid job count');
  const totals = {jobs: report.jobs.length, tracked: 0, partial: 0, unavailable: 0, untracked: 0, not_run: 0, pending: 0,
    commands: 0, skipped: 0, ran: 0, exited_early: 0, failed: 0, command_ms: 0, lookup_ms: 0, runner_ms: 0};
  const coverage = {complete: 'tracked', partial: 'partial', unavailable: 'unavailable', untracked: 'untracked', 'not-run': 'not_run', pending: 'pending'};
  const commands = includeCommands ? [] : null;
  let truncated = false;
  let hasPairs = false;
  for (const job of report.jobs) {
    if (!Object.hasOwn(coverage, job?.coverage)) throw new Error('invalid job coverage');
    totals[coverage[job.coverage]]++;
    if (job.seconds != null) totals.runner_ms = add(totals.runner_ms, number(job.seconds, MAX_TIME / 1000) * 1000, MAX_TIME);
    if (job.totals != null) {
      const t = job.totals;
      // Missing counters on partial evidence are unknown, not executions.
      if (t.commands != null) {
        const n = number(t.commands, MAX_COUNT);
        const skipped = t.skipped == null ? 0 : number(t.skipped, MAX_COUNT);
        const early = t.exited_early == null ? 0 : number(t.exited_early, MAX_COUNT);
        totals.commands = add(totals.commands, n, MAX_COUNT);
        totals.skipped = add(totals.skipped, skipped, MAX_COUNT);
        totals.exited_early = add(totals.exited_early, early, MAX_COUNT);
        totals.ran = add(totals.ran, executions(t), MAX_COUNT);
        totals.failed = add(totals.failed, t.failed == null ? 0 : number(t.failed, MAX_COUNT), MAX_COUNT);
      }
      for (const key of ['command_ms', 'lookup_ms']) {
        if (t[key] != null) totals[key] = add(totals[key], number(t[key], MAX_TIME), MAX_TIME);
      }
    }
    if (job.commands != null) {
      if (!Array.isArray(job.commands)) throw new Error('invalid commands');
      for (const entry of job.commands) {
        if (typeof entry?.key !== 'string' || !/^[A-Za-z0-9_./-]{1,256}$/.test(entry.key)) throw new Error('invalid command key');
        const hasWithout = Object.hasOwn(entry, 'without_ms');
        const hasWith = Object.hasOwn(entry, 'with_ms');
        if (hasWithout !== hasWith) throw new Error('incomplete command comparison');
        let pair;
        if (hasWithout) {
          hasPairs = true;
          pair = {without_ms: number(entry.without_ms, MAX_TIME), with_ms: number(entry.with_ms, MAX_TIME)};
          if (pair.with_ms > pair.without_ms ||
              (entry.decision === 'run' && pair.with_ms !== pair.without_ms) ||
              (entry.decision === 'skip' && pair.with_ms !== 0) ||
              !['run', 'skip', 'early'].includes(entry.decision)) throw new Error('inconsistent command comparison');
        }
        if (!commands) continue;
        if (commands.length === 1024) { truncated = true; continue; }
        commands.push({cmd: createHash('sha256').update(`stoop hosted command v1\n${repoId}\n${entry.key}`).digest('hex').slice(0, 32),
          decision: decisions.has(entry.decision) ? entry.decision : 'unknown',
          ms: nullableTime(entry.ms), lookup_ms: nullableTime(entry.lookup_ms), prior_ms: nullableTime(entry.prior_ms),
          ...pair});
      }
    }
  }
  if (totals.pending !== report.pending || totals.skipped + totals.ran + totals.exited_early > totals.commands || totals.failed > totals.commands) throw new Error('inconsistent totals');
  const savings = {};
  for (const key of savingsKeys) savings[key] = number(report.savings?.[key], key.endsWith('_ms') ? MAX_TIME : MAX_COUNT);
  if (savings.realized_ms !== savings.planner_ms + savings.post_launch_ms) throw new Error('inconsistent savings');
  if (savings.post_launch_ms > 0 && totals.skipped + totals.exited_early === 0) throw new Error('unsubstantiated savings');
  const record = {v: 1, mode, run, totals, savings, commands, truncated};
  if (Object.hasOwn(report.savings, 'cost')) {
    const source = report.savings.cost;
    if (source === null || typeof source !== 'object' || Array.isArray(source) ||
        typeof source.rates !== 'string' || !/^stoop-rates\/[1-9][0-9]{0,5}$/.test(source.rates)) throw new Error('invalid hosted cost');
    const cost = {rates: source.rates};
    for (const key of ['usd_micros', 'priced_ms', 'unpriced_ms', 'projected_usd_micros', 'projected_priced_ms', 'projected_unpriced_ms']) {
      cost[key] = number(source[key], key.endsWith('_ms') ? MAX_TIME : Number.MAX_SAFE_INTEGER);
    }
    if (cost.priced_ms + cost.unpriced_ms !== savings.realized_ms ||
        cost.projected_priced_ms + cost.projected_unpriced_ms !== savings.projected_ms ||
        cost.usd_micros > cost.priced_ms * 10 || cost.projected_usd_micros > cost.projected_priced_ms * 10) throw new Error('inconsistent hosted cost');
    record.v = 2;
    record.cost = cost;
  }
  if (Object.hasOwn(report, 'outcomes')) {
    if (record.cost?.rates !== 'stoop-rates/2') throw new Error('outcomes require stoop-rates/2');
    record.breakdown = breakdownOf(report, totals, mode === 'public' ? 'public' : visibility);
  }
  const comparison = comparisonOf(report);
  if (comparison) record.comparison = comparison;
  if (record.v !== 2 && (record.comparison || hasPairs)) throw new Error('comparison requires hosted v2 cost');
  if (Buffer.byteLength(JSON.stringify(record)) > MAX_RECORD_BYTES) throw new Error('hosted record too large');
  return record;
}

function validBearer(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 8192 && !/[^\x21-\x7e]/.test(value);
}

async function limitedText(response, remaining) {
  if (response.status !== 200) {
    response.body?.cancel().catch(() => {});
    return;
  }
  const decoder = new TextDecoder('utf-8', {fatal: true});
  let text = '';
  for await (const chunk of response.body) {
    remaining -= chunk.byteLength;
    if (remaining < 0) return;
    text += decoder.decode(chunk, {stream: true});
  }
  return text + decoder.decode();
}

function parseSnapshot(text) {
  // The four allowed keys are the only strings. Count separators before JSON.parse
  // can hide duplicate keys, and compare numbers with their unrounded wire tokens.
  if (!text || text.match(/:/g)?.length !== 4) return;
  const body = JSON.parse(text, (_, value, context) =>
    typeof value === 'number' && String(value) !== context.source ? null : value);
  if (!body || Object.keys(body).length !== 1 || !Object.hasOwn(body, 'badge_snapshot')) return;
  const snapshot = body.badge_snapshot;
  if (!snapshot || Object.keys(snapshot).length !== badgeKeys.length ||
      !badgeKeys.every((key) => Object.hasOwn(snapshot, key) && Number.isSafeInteger(snapshot[key]))) return;
  const {as_of, jobs, net_saved_ms} = snapshot;
  const now = Math.floor(Date.now() / 1000);
  if (jobs < 1 || as_of < 1 || as_of > 253402300799 || as_of < now - 300 || as_of > now + 60) return;
  return {as_of, jobs, net_saved_ms};
}

async function badgeSnapshot(coreApi, fetcher, request) {
  if (!validBearer(request?.token) || typeof request.url !== 'string' || /[\s\\#]/.test(request.url)) return;
  const controller = new AbortController();
  const {signal} = controller;
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    // The toolkit cannot cancel a mint. Use the same GitHub endpoint with a
    // single deadline for the optional token, claim and both response bodies.
    const url = new URL(request.url);
    if (url.protocol !== 'https:' || url.username || url.password || url.port || url.searchParams.has('audience') ||
        !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+actions\.githubusercontent\.com$/.test(url.hostname)) return;
    const separator = request.url.includes('?') ? '&' : '?';
    const endpoint = `${request.url}${separator}audience=${encodeURIComponent(CLAIM_ORIGIN)}`;
    const mint = await fetcher(endpoint, {method: 'GET', redirect: 'error', signal,
      headers: {accept: 'application/json', authorization: `Bearer ${request.token}`}});
    const tokenText = await limitedText(mint, 16 * 1024);
    if (!tokenText || signal.aborted) return;
    const oidc = JSON.parse(tokenText)?.value;
    if (!validBearer(oidc)) return;
    coreApi.setSecret(oidc);
    const response = await fetcher(`${CLAIM_ORIGIN}/v1/claim`, {method: 'POST', redirect: 'error', signal,
      headers: {'X-Stoop-Badge-Snapshot': '1', authorization: `Bearer ${oidc}`}});
    return parseSnapshot(await limitedText(response, 1024));
  } catch {
    // The optional response (including a legacy badge handle) stays out of logs.
    return;
  } finally {
    clearTimeout(timer);
  }
}

export async function publishHosted({env, coreApi, execute, fetcher = fetch, oidcRequest, token, repo, source, document, mode, includeCommands}) {
  if (mode === 'off' || env.DO_NOT_TRACK) return false;
  if (!['public', 'private'].includes(mode) || env.GITHUB_EVENT_NAME !== 'workflow_run' || !source.event ||
      source.event.repository?.full_name !== repo || document?.repo !== repo) throw new Error('untrusted publishing context');
  const child = {...env, GH_TOKEN: token};
  const api = async (endpoint, paginate = false) => {
    const result = await execute('gh', paginate ? ['api', '--paginate', '--slurp', endpoint] : ['api', endpoint],
      {env: child, windowsHide: true, timeout: 30000, maxBuffer: 4 * 1024 * 1024});
    return JSON.parse(result.stdout);
  };
  const repository = await api(`repos/${repo}`);
  if (!Number.isSafeInteger(repository.id) || repository.id < 1 || String(repository.id) !== env.GITHUB_REPOSITORY_ID ||
      repository.full_name !== repo || source.event.repository?.id !== repository.id ||
      !Number.isSafeInteger(source.event.workflow_run.head_repository?.id) || source.event.workflow_run.head_repository.id < 1 ||
      String(source.event.workflow_run.id) !== source.id || String(source.event.workflow_run.run_attempt) !== source.attempt ||
      typeof repository.default_branch !== 'string' || !repository.default_branch ||
      env.GITHUB_WORKFLOW_REF !== `${repo}/.github/workflows/stoop-report.yml@refs/heads/${repository.default_branch}`) throw new Error('untrusted reporting workflow');
  const visibilityMatches = (repository.visibility !== undefined || repository.private !== undefined) &&
    (repository.visibility === undefined || repository.visibility === mode) &&
    (repository.private === undefined || repository.private === (mode === 'private'));
  if (mode === 'public' && !visibilityMatches) throw new Error('live repository visibility mismatch');
  const metadata = await api(`repos/${repo}/actions/runs/${source.id}/attempts/${source.attempt}`);
  if (String(metadata.id) !== source.id || String(metadata.run_attempt) !== source.attempt ||
      metadata.repository?.id !== repository.id || metadata.head_repository?.id !== source.event.workflow_run.head_repository.id ||
      metadata.head_repository?.full_name !== source.event.workflow_run.head_repository.full_name ||
      metadata.workflow_id !== source.event.workflow_run.workflow_id ||
      metadata.head_sha !== source.event.workflow_run.head_sha || metadata.status !== 'completed') throw new Error('source run mismatch');
  const pushRefKind = await resolvePushRef(metadata, repo, api);
  const repoVisibility = repository.visibility ?? (typeof repository.private === 'boolean' ? (repository.private ? 'private' : 'public') : undefined);
  const record = hostedRecord({document, metadata, repoId: repository.id, mode, repoVisibility, includeCommands, pushRefKind});
  const oidc = await coreApi.getIDToken(ENDPOINT);
  if (!oidc) throw new Error('hosted publication failed');
  // Job metrics can be disabled independently of hosted history.
  if (record.v === 2 && visibilityMatches && (env.STOOP_REPORT === undefined || /^(1|true|yes|on|end)$/i.test(env.STOOP_REPORT.trim()))) {
    const snapshot = await badgeSnapshot(coreApi, fetcher, oidcRequest);
    if (snapshot) record.badge_snapshot = snapshot;
  }
  let body = JSON.stringify(record);
  if (record.badge_snapshot && Buffer.byteLength(body) > MAX_RECORD_BYTES) {
    delete record.badge_snapshot;
    body = JSON.stringify(record);
  }
  const send = (body) => fetcher(ENDPOINT, {method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30000),
    headers: {'content-type': 'application/json', authorization: `Bearer ${oidc}`}, body});
  let response = await send(body);
  // Older servers reject unknown fields before storing the report. Keep the
  // original badge reading until a server explicitly rejects that body too.
  for (const key of ['breakdown', 'badge_snapshot']) {
    if (response.status !== 400) break;
    if (!Object.hasOwn(record, key)) continue;
    response.body?.cancel().catch(() => {});
    delete record[key];
    response = await send(JSON.stringify(record));
  }
  if (response.status !== 204) throw new Error('hosted publication failed');
  return true;
}
