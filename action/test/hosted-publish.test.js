import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {hostedRecord, publishHosted, resolvePushRef} from '../src/lib/hosted-publish.js';

const sha = 'a'.repeat(40);
const claimOrigin = 'https://metrics.stoop.build';
const claimURL = `${claimOrigin}/v1/claim`;
const reportsURL = 'https://reports.stoop.build/v1/runs';
const tokenURL = 'https://pipelines.actions.githubusercontent.com/token?api-version=2&context=test%20value';
const validCost = {rates: 'stoop-rates/1', usd_micros: 60, priced_ms: 20, unpriced_ms: 5,
  projected_usd_micros: 20, projected_priced_ms: 10, projected_unpriced_ms: 2};
const snapshot = {as_of: 1_800_000_000, jobs: 17, net_saved_ms: -250};
function example() {
  const metadata = {id: 123, run_attempt: 2, workflow_id: 44, head_sha: sha, event: 'pull_request',
    head_branch: 'sensitive/private-branch', pull_requests: [{number: 9}], run_started_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:01:00Z', conclusion: 'success', status: 'completed',
    repository: {id: 77}, head_repository: {id: 77, full_name: 'owner/repo'}};
  const document = {schema: 'stoop.ci.report/1', repo: 'owner/repo', runs: [{id: 123, attempt: 2, sha, pending: 0,
    savings: {realized_ms: 25, planner_ms: 10, post_launch_ms: 15, projected_ms: 12, overlap_commands: 0, unknown: 0, unverified: 0, conflicts: 0},
    jobs: [{coverage: 'complete', name: 'DO-NOT-UPLOAD-SECRET', seconds: 2,
      totals: {commands: 2, ran: 0, recorded: 1, skipped: 1, exited_early: 0, failed: 0, command_ms: 50, lookup_ms: 3},
      commands: [{key: 'compile/build', decision: 'run', ms: 50, lookup_ms: null, prior_ms: null, reason: 'PRIVATE-REASON'},
        {key: 'compile/test', decision: 'skip', ms: null, lookup_ms: 3, prior_ms: 15}]}]}]};
  return {metadata, document};
}
function addBreakdown(run) {
  run.visibility = 'private';
  run.jobs.push(
    {coverage: 'complete', seconds: 1, totals: {commands: 1, skipped: 0, exited_early: 0, command_ms: 1000}},
    {coverage: 'complete', seconds: 3, totals: {commands: 1, skipped: 1, exited_early: 0, lookup_ms: 2}},
    {coverage: 'not-run'}, {coverage: 'partial'}, {coverage: 'untracked'},
  );
  run.outcomes = {full: 1, stooped: 1, mixed: 1, not_launched: 2, other: 2, label: 'private-outcome'};
  run.comparison = {without_ms: 151089, with_ms: 1050, matched: 6, unmatched: 1};
  Object.assign(run.savings, {realized_ms: 150039, planner_ms: 60029, post_launch_ms: 90010, projected_ms: 6002, unknown: 1});
  run.savings.cost = {
    rates: 'stoop-rates/2', usd_micros: 11000, priced_ms: 150038, unpriced_ms: 1,
    projected_usd_micros: 6200, projected_priced_ms: 6000, projected_unpriced_ms: 2,
    classes: [
      {class: 'github-linux-x64', name: 'private-label', usd_micros_per_minute: 6000, realized_ms: 90009, usd_micros: 9000, projected_ms: 0, projected_usd_micros: 0},
      {class: 'github-macos', name: 'projection only', usd_micros_per_minute: 62000, realized_ms: 0, usd_micros: 0, projected_ms: 6000, projected_usd_micros: 6200},
      {class: 'namespace-linux-amd64-2x4', name: 'private-group', usd_micros_per_minute: 2000, realized_ms: 60029, usd_micros: 2000, projected_ms: 0, projected_usd_micros: 0},
    ],
  };
}
function context({v2 = false, live = {visibility: 'private'}, mint, claim, publish} = {}) {
  const {metadata, document} = example();
  if (v2) document.runs[0].savings.cost = {...validCost};
  const event = {repository: {id: 77, full_name: 'owner/repo'}, workflow_run: {id: 123, run_attempt: 2, workflow_id: 44, head_sha: sha,
    repository: {id: 77, full_name: 'owner/repo'}, head_repository: {id: 77, full_name: 'owner/repo'}}};
  const env = {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_REPOSITORY_ID: '77', GITHUB_WORKFLOW_REF: 'owner/repo/.github/workflows/stoop-report.yml@refs/heads/main'};
  const seen = {calls: [], requests: [], audience: [], mints: [], masked: []};
  const execute = async (cmd, args, options) => {
    seen.calls.push({cmd, args, env: options.env});
    const response = args[1] === 'repos/owner/repo' ? {id: 77, full_name: 'owner/repo', default_branch: 'main', ...live} : metadata;
    return {stdout: JSON.stringify(response)};
  };
  const coreApi = {
    async getIDToken(audience) { seen.audience.push(audience); return 'oidc-token'; },
    setSecret(value) { seen.masked.push(value); },
  };
  const fetcher = async (url, options) => {
    if (options.method === 'GET') {
      seen.mints.push({url, ...options});
      return mint ? mint(options) : Response.json({value: 'claim-token'});
    }
    seen.requests.push({url, ...options});
    if (url === claimURL) {
      seen.claimMasked = seen.masked.includes('claim-token');
      return claim ? claim(options) : Response.json({badge_snapshot: snapshot});
    }
    return publish ? publish() : {status: 204};
  };
  const oidcRequest = {url: tokenURL, token: 'request-token'};
  const args = {env, coreApi, execute, fetcher, oidcRequest, token: 'github-token', repo: 'owner/repo', source: {id: '123', attempt: '2', event}, document, mode: 'private', includeCommands: false};
  return {args, seen, metadata, document};
}

test('projection counts actual execution, excludes private data and hashes command keys per repository', () => {
  const {metadata, document} = example();
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: true};
  const record = hostedRecord(args);
  assert.equal(record.totals.ran, 1);
  assert.equal(record.totals.skipped, 1);
  assert.equal(record.totals.exited_early, 0);
  assert.equal(record.totals.runner_ms, 2000);
  assert.equal(record.run.ref_kind, 'pull_request');
  assert.equal(record.run.pr_number, 9);
  assert.equal(record.commands[0].cmd, createHash('sha256').update('stoop hosted command v1\n77\ncompile/build').digest('hex').slice(0, 32));
  assert.notEqual(hostedRecord({...args, repoId: 78}).commands[0].cmd, record.commands[0].cmd);
  assert.doesNotMatch(JSON.stringify(record), /DO-NOT-UPLOAD|PRIVATE-REASON|compile\/build|sensitive|owner\/repo/);
  assert.equal(hostedRecord({...args, includeCommands: false}).commands, null);
});

test('v2 publishes only sanitized cost and matches the shared wire vector', async () => {
  const {metadata, document} = example();
  const run = document.runs[0];
  run.visibility = 'private';
  Object.assign(run.jobs[0], {runner_class: 'github-linux-x64', labels: ['private-label'], runner_group: 'Default'});
  run.savings.cost = {...validCost, classes: [{name: 'private-class'}]};
  run.comparison = {without_ms: 75, with_ms: 50, matched: 3, unmatched: 0};
  Object.assign(run.jobs[0].commands[0], {without_ms: 50, with_ms: 50});
  Object.assign(run.jobs[0].commands[1], {without_ms: 15, with_ms: 0});
  const args = {document, metadata, repoId: 77, mode: 'private', repoVisibility: 'private', includeCommands: true};
  const record = hostedRecord(args);
  const vector = JSON.parse(await readFile(new URL('../../collector/internal/hosted/testdata/run-v2.json', import.meta.url), 'utf8'));
  assert.deepEqual(record, vector);
  assert.doesNotMatch(JSON.stringify(record), /private-label|Default|private-class|github-linux-x64/);
  const aggregateOnly = hostedRecord({...args, includeCommands: false});
  assert.deepEqual(aggregateOnly.comparison, run.comparison);
  assert.equal(aggregateOnly.commands, null);
  assert.doesNotMatch(JSON.stringify(aggregateOnly), /compile|private-label|Default|private-class|github-linux-x64|"cmd"/);
  for (const [key, value] of [['rates', 'stoop-rates/0'], ['priced_ms', 19], ['usd_micros', 201],
    ['projected_usd_micros', 101], ['unpriced_ms', null], ['projected_priced_ms', -1]]) {
    const original = run.savings.cost[key];
    run.savings.cost[key] = value;
    assert.throws(() => hostedRecord(args), undefined, key);
    run.savings.cost[key] = original;
  }
  run.visibility = 'public';
  assert.throws(() => hostedRecord(args), /visibility mismatch/);
  run.visibility = null;
  assert.equal(hostedRecord(args).v, 2);
  run.savings.cost = null;
  assert.throws(() => hostedRecord(args), /invalid hosted cost/);
  delete run.savings.cost;
  assert.throws(() => hostedRecord(args), /comparison requires hosted v2 cost/);
  delete run.comparison;
  for (const entry of run.jobs[0].commands) {
    delete entry.without_ms;
    delete entry.with_ms;
  }
  assert.equal(hostedRecord(args).v, 1);
});

test('the shared v2 breakdown includes measured classes only and no private labels', async () => {
  const {metadata, document} = example();
  const run = document.runs[0];
  addBreakdown(run);
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: false};
  const vector = JSON.parse(await readFile(new URL('../../collector/schema/hosted-run-v2-vectors.json', import.meta.url), 'utf8'));
  assert.deepEqual(hostedRecord(args), vector);
  const detailed = hostedRecord({...args, includeCommands: true});
  assert.deepEqual(detailed.breakdown, vector.breakdown);
  assert.doesNotMatch(JSON.stringify(detailed), /private-|DO-NOT-UPLOAD|projection only|github-macos|compile/);
  // The CLI can list projection-only classes when no measured savings were priced.
  const cost = run.savings.cost;
  Object.assign(cost, {priced_ms: 0, unpriced_ms: run.savings.realized_ms, usd_micros: 0, classes: [cost.classes[1]]});
  assert.deepEqual(hostedRecord(args).breakdown, {jobs: vector.breakdown.jobs});
  delete cost.classes;
  assert.deepEqual(hostedRecord(args).breakdown, {jobs: vector.breakdown.jobs});
});

test('the publisher checks the published rates for the repository, independent of report privacy', async () => {
  const schema = JSON.parse(await readFile(new URL('../../collector/schema/hosted-run-v2.json', import.meta.url), 'utf8'));
  const {metadata, document} = example();
  const run = document.runs[0];
  addBreakdown(run);
  const cost = run.savings.cost;
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: false};
  for (const id of schema.fields.breakdown.fields.classes.items.fields.class.values) {
    for (const visibility of ['private', 'public']) {
      run.visibility = visibility;
      const rate = visibility === 'public' && id.startsWith('github-') ? 0 : schema['stoop-rates/2'][id];
      cost.usd_micros = Math.floor(cost.priced_ms * rate / 60000);
      cost.projected_usd_micros = Math.floor(cost.projected_priced_ms * rate / 60000);
      const row = {class: id, usd_micros_per_minute: rate, realized_ms: cost.priced_ms, usd_micros: cost.usd_micros};
      cost.classes = [{...row, projected_ms: cost.projected_priced_ms, projected_usd_micros: cost.projected_usd_micros}];
      assert.deepEqual(hostedRecord({...args, mode: visibility}).breakdown.classes, [row]);
      assert.deepEqual(hostedRecord(args).breakdown.classes, [row]);
      cost.classes[0].usd_micros_per_minute++;
      assert.throws(() => hostedRecord(args), /runner/);
    }
  }
  run.visibility = 'private';
  assert.throws(() => hostedRecord({...args, mode: 'public'}), /visibility/);
});

test('a private report can publish a public repository with zero GitHub prices', async () => {
  const {args, document, seen} = context({live: {visibility: 'public', private: false}});
  const run = document.runs[0];
  addBreakdown(run);
  run.visibility = 'public';
  const cost = run.savings.cost;
  cost.usd_micros = 2000;
  cost.projected_usd_micros = 0;
  for (const row of cost.classes.slice(0, 2)) Object.assign(row, {usd_micros_per_minute: 0, usd_micros: 0, projected_usd_micros: 0});
  assert.equal(await publishHosted(args), true);
  assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
  const record = JSON.parse(seen.requests[0].body);
  assert.equal(record.mode, 'private');
  assert.deepEqual(record.breakdown.classes.map((r) => r.usd_micros_per_minute), [0, 2000]);
});

test('an internal repository uses the CLI private rates', async () => {
  const {args, document, seen} = context({live: {visibility: 'internal', private: true}});
  addBreakdown(document.runs[0]);
  assert.equal(await publishHosted(args), true);
  assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
  assert.equal(JSON.parse(seen.requests[0].body).breakdown.classes[0].usd_micros_per_minute, 6000);
});

test('malformed outcomes or class evidence fail before minting or attempting a downgrade', async () => {
  for (const mutate of [
    (r) => { delete r.savings.cost; },
    (_, cost) => { cost.rates = 'stoop-rates/1'; },
    (r) => { r.outcomes = null; },
    (r) => { delete r.outcomes.full; },
    (r) => { r.outcomes.stooped = 0.5; },
    (r) => { r.outcomes.not_launched = 1000001; },
    (r) => { r.outcomes.other = 1; },
    (r) => { r.outcomes.other = 4; },
    (r) => { Object.assign(r.outcomes, {not_launched: 0, other: 3}); },
    (r) => { r.jobs[0].coverage = 'partial'; },
    (r) => { r.jobs[2].totals.skipped = 0; },
    (_, cost) => { cost.classes = null; },
    (_, cost) => { delete cost.classes; },
    (_, cost) => { cost.classes[0].class = 'customer-label'; },
    (_, cost) => { cost.classes.reverse(); },
    (_, cost) => { cost.classes.splice(1, 0, {...cost.classes[0], realized_ms: 0, usd_micros: 0}); },
    (_, cost) => { cost.classes[0].realized_ms--; },
    (_, cost) => { cost.classes[0].usd_micros++; cost.usd_micros++; },
    (_, cost) => { cost.usd_micros++; },
    (_, cost) => { cost.classes[1].usd_micros = 1; },
    (_, cost) => { Object.assign(cost.classes[0], {usd_micros_per_minute: 0, usd_micros: 0}); cost.usd_micros = 2000; },
    (_, cost) => { Object.assign(cost.classes[2], {usd_micros_per_minute: 4000, usd_micros: 4001}); cost.usd_micros = 13001; },
  ]) {
    const {args, seen, document} = context();
    const run = document.runs[0];
    addBreakdown(run);
    mutate(run, run.savings.cost);
    await assert.rejects(publishHosted(args), undefined, String(mutate));
    assert.deepEqual([seen.audience, seen.mints, seen.requests], [[], [], []]);
  }
});

test('v2 accepts older cost-only records and rejects invalid comparison pairs', () => {
  const {metadata, document} = example();
  const run = document.runs[0];
  run.savings.cost = {...validCost};
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: true};
  assert.equal(hostedRecord(args).v, 2);
  assert.equal(Object.hasOwn(hostedRecord(args), 'comparison'), false);
  const entry = run.jobs[0].commands[0];
  for (const comparison of [
    null, {}, {without_ms: 0, with_ms: 0, matched: 0, unmatched: 0, label: 'private'},
    {without_ms: 1, with_ms: 0, matched: 0, unmatched: 0},
    {without_ms: 4320000000001, with_ms: 0, matched: 1, unmatched: 0},
    {without_ms: 0, with_ms: 0, matched: 1000001, unmatched: 0},
    {without_ms: 0, with_ms: 0, matched: 1, unmatched: -1},
    {without_ms: 10, with_ms: 11, matched: 1, unmatched: 0},
    {without_ms: 50, with_ms: 30, matched: 1, unmatched: 0},
  ]) {
    run.comparison = comparison;
    assert.throws(() => hostedRecord(args));
  }
  delete run.comparison;
  for (const pair of [
    {without_ms: 1}, {with_ms: 1}, {without_ms: null, with_ms: 1},
    {without_ms: 1, with_ms: -1}, {without_ms: 1, with_ms: 4320000000001},
    {without_ms: 1, with_ms: 0}, {without_ms: 1, with_ms: 2},
  ]) {
    Object.assign(entry, pair);
    assert.throws(() => hostedRecord(args));
    assert.throws(() => hostedRecord({...args, includeCommands: false}));
    delete entry.without_ms;
    delete entry.with_ms;
  }
  run.comparison = {without_ms: 0, with_ms: 0, matched: 0, unmatched: 1};
  assert.throws(() => hostedRecord(args), /inconsistent hosted comparison/);
  run.savings.realized_ms = run.savings.planner_ms = run.savings.post_launch_ms = 0;
  run.savings.cost.priced_ms = run.savings.cost.unpriced_ms = run.savings.cost.usd_micros = 0;
  assert.deepEqual(hostedRecord(args).comparison, run.comparison);
  entry.decision = 'skip';
  Object.assign(entry, {without_ms: 10, with_ms: 2});
  assert.throws(() => hostedRecord(args), /inconsistent command comparison/);
  entry.decision = 'early';
  Object.assign(entry, {without_ms: 10, with_ms: 5});
  assert.equal(hostedRecord(args).commands[0].with_ms, 5);
  entry.with_ms = 11;
  assert.throws(() => hostedRecord(args), /inconsistent command comparison/);
  entry.decision = 'unknown';
  entry.with_ms = 0;
  assert.throws(() => hostedRecord(args), /inconsistent command comparison/);
});

test('projection has the shared service vector shape and permitted enum values', async () => {
  const vector = JSON.parse(await readFile(new URL('../../collector/schema/hosted-run-vectors.json', import.meta.url), 'utf8'));
  const schema = JSON.parse(await readFile(new URL('../../collector/schema/hosted-run-v1.json', import.meta.url), 'utf8'));
  const {metadata, document} = example();
  const record = hostedRecord({document, metadata, repoId: 77, mode: 'private', includeCommands: true});
  for (const key of ['run', 'totals', 'savings']) {
    assert.deepEqual(Object.keys(record[key]).sort(), Object.keys(vector[key]).sort());
    assert.deepEqual(Object.keys(record[key]).sort(), Object.keys(schema.fields[key].fields).sort());
  }
  assert.deepEqual(Object.keys(record).sort(), Object.keys(vector).sort());
  assert.deepEqual(Object.keys(record.commands[0]).sort(), Object.keys(vector.commands[0]).sort());
  for (const field of ['event', 'ref_kind', 'conclusion']) {
    assert.ok(schema.fields.run.fields[field].values.includes(record.run[field]));
  }
  assert.ok(schema.fields.commands.items.fields.decision.values.includes(record.commands[0].decision));
});

test('PR and merge queue kinds follow event without requiring an associated PR', () => {
  const {metadata, document} = example();
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: false};
  metadata.pull_requests = [];
  assert.equal(hostedRecord(args).run.ref_kind, 'pull_request');
  assert.equal(hostedRecord(args).run.pr_number, null);
  metadata.event = 'pull_request_target';
  assert.equal(hostedRecord(args).run.ref_kind, 'pull_request');
  metadata.event = 'merge_group';
  metadata.head_branch = 'gh-readonly-queue/feature/nested/pr-42-abcdef';
  assert.equal(hostedRecord(args).run.ref_kind, 'merge_queue');
  assert.equal(hostedRecord(args).run.pr_number, 42);
  metadata.head_branch = 'unrecognized';
  assert.equal(hostedRecord(args).run.ref_kind, 'merge_queue');
  assert.equal(hostedRecord(args).run.pr_number, null);
  metadata.event = 'push';
  metadata.pull_requests = [{number: 33}];
  assert.equal(hostedRecord({...args, pushRefKind: 'branch'}).run.ref_kind, 'branch');
  assert.equal(hostedRecord({...args, pushRefKind: 'branch'}).run.pr_number, null);
});

test('partial evidence counts known disjoint executions without counting failures twice', () => {
  const {metadata, document} = example();
  const job = document.runs[0].jobs[0];
  job.coverage = 'partial';
  Object.assign(job.totals, {commands: 4, skipped: 1, exited_early: null, ran: 1, recorded: 1, failed: 1});
  const record = hostedRecord({document, metadata, repoId: 77, mode: 'private', includeCommands: false});
  assert.equal(record.totals.ran, 2);
  assert.equal(record.totals.failed, 1);
  assert.equal(record.totals.partial, 1);
});

test('early exits are excluded from executions and support saved time', () => {
  const {metadata, document} = example();
  const t = document.runs[0].jobs[0].totals;
  Object.assign(t, {commands: 2, skipped: 0, exited_early: 1, recorded: 1, ran: 0});
  const record = hostedRecord({document, metadata, repoId: 77, mode: 'public', includeCommands: false});
  assert.equal(record.totals.ran, 1);
  assert.equal(record.totals.exited_early, 1);
});

test('v1 publication uses only the fixed reports endpoint and authenticates exact source run', async () => {
  const {args, seen} = context();
  assert.equal(await publishHosted(args), true);
  assert.deepEqual(seen.calls.map((c) => c.args), [['api', 'repos/owner/repo'], ['api', 'repos/owner/repo/actions/runs/123/attempts/2']]);
  assert.ok(seen.calls.every((c) => c.env.GH_TOKEN === 'github-token' && !c.args.join(' ').includes('github-token')));
  assert.deepEqual(seen.audience, [reportsURL]);
  assert.deepEqual(seen.mints, []);
  assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
  assert.equal(seen.requests[0].headers.authorization, 'Bearer oidc-token');
  assert.doesNotMatch(seen.requests[0].body, /DO-NOT-UPLOAD|sensitive|PRIVATE-REASON|compile\/build|github-token|oidc-token/);
  assert.equal(JSON.parse(seen.requests[0].body).commands, null);
});

test('v2 relays fresh signed net savings separately from the original run using distinct audiences', async (t) => {
  t.mock.method(Date, 'now', () => snapshot.as_of * 1000);
  for (const [mode, offset, net] of [['private', -300, -250], ['public', 60, 0],
    ['private', 0, Number.MAX_SAFE_INTEGER], ['private', 0, Number.MIN_SAFE_INTEGER]]) {
    const value = {...snapshot, as_of: snapshot.as_of + offset, net_saved_ms: net, jobs: Number.MAX_SAFE_INTEGER};
    const live = mode === 'public' ? {private: false} : {visibility: 'private', private: true};
    const {args, seen, document} = context({v2: true, live, claim: () => Response.json({badge_snapshot: value})});
    args.mode = mode;
    args.env.STOOP_REPORT_URL = 'https://untrusted.invalid';
    document.runs[0].badge_snapshot = {jobs: 0, net_saved_ms: 'untrusted'};
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.audience, [reportsURL]);
    assert.deepEqual(seen.mints.map((r) => r.url), [`${tokenURL}&audience=${encodeURIComponent(claimOrigin)}`]);
    const [mint] = seen.mints;
    assert.equal(mint.redirect, 'error');
    assert.deepEqual(mint.headers, {accept: 'application/json', authorization: 'Bearer request-token'});
    assert.equal(seen.claimMasked, true);
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL]);
    const [read, write] = seen.requests;
    assert.equal(read.signal, mint.signal);
    assert.equal(read.method, 'POST');
    assert.equal(read.redirect, 'error');
    assert.ok(read.signal instanceof AbortSignal);
    assert.deepEqual(read.headers, {'X-Stoop-Badge-Snapshot': '1', authorization: 'Bearer claim-token'});
    assert.equal(read.body, undefined);
    assert.equal(write.redirect, 'error');
    assert.equal(write.headers.authorization, 'Bearer oidc-token');
    assert.doesNotMatch(write.body, /untrusted|github-token|claim-token|request-token|oidc-token|owner\/repo/);
    const record = JSON.parse(write.body);
    assert.equal(record.v, 2);
    assert.deepEqual(record.badge_snapshot, value);
    assert.deepEqual(record.savings, example().document.runs[0].savings);
  }
});

test('public publication requires live public visibility before either token is requested', async () => {
  for (const live of [{private: true}, {visibility: 'private'}, {visibility: 'internal'},
    {visibility: 'public', private: true}, {visibility: 'private', private: false}, {}]) {
    const {args, seen} = context({v2: true, live});
    args.mode = 'public';
    args.document.runs[0].visibility = 'public';
    await assert.rejects(publishHosted(args), /visibility/);
    assert.deepEqual([seen.audience, seen.mints, seen.requests], [[], [], []]);
  }
  for (const live of [{visibility: 'public'}, {}]) {
    const {args, seen} = context({v2: true, live});
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.mints, []);
    assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
  }
});

test('rejects duplicate fields, oversized bodies and numeric tokens that round to valid integers', async (t) => {
  t.mock.method(Date, 'now', () => snapshot.as_of * 1000);
  const valid = JSON.stringify({badge_snapshot: snapshot});
  for (const text of [
    ...['3.0', '3e0', '1e-400', '-0', '9007199254740992', '3.00000000000000001'].map((n) => valid.replace('-250', n)),
    valid.replace('"jobs":17', '"jobs":17.0000000000000001'),
    valid.replace('"jobs":17', '"jobs":9,"jobs":17'),
    valid.replace('"jobs":17', '"\\u006aobs":9,"jobs":17'),
    `{"badge_snapshot":null,${valid.slice(1)}`,
    valid.padEnd(1025),
  ]) {
    const {args, seen} = context({v2: true, claim: () => new Response(text)});
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL]);
    assert.equal(Object.hasOwn(JSON.parse(seen.requests[1].body), 'badge_snapshot'), false, text);
  }
});

test('missing, legacy, malformed and stale claims leave the exact hosted report intact', async (t) => {
  t.mock.method(Date, 'now', () => snapshot.as_of * 1000);
  const invalid = [
    null, {}, {badge: 'private-handle'}, {badge: 'private-handle', badge_snapshot: snapshot},
    ...[null, [], {}, {...snapshot, badge: 'private-handle'}, {jobs: 1, as_of: snapshot.as_of},
      ...[0, -1, 0.5, '2', null, Number.MAX_SAFE_INTEGER + 1].map((jobs) => ({...snapshot, jobs})),
      ...[null, '0', false, -0.25, Number.MIN_SAFE_INTEGER - 1, Number.MAX_SAFE_INTEGER + 1].map((net_saved_ms) => ({...snapshot, net_saved_ms})),
      ...[snapshot.as_of - 301, snapshot.as_of + 61, snapshot.as_of + 0.5, String(snapshot.as_of), null, 0, 253402300800]
        .map((as_of) => ({...snapshot, as_of})),
    ].map((badge_snapshot) => ({badge_snapshot})),
  ];
  for (const claim of [
    ...invalid.map((body) => () => Response.json(body)),
    () => new Response('private-handle'),
    ...[204, 302, 400, 401, 403, 404, 429, 503].map((status) => () => new Response(null, {status})),
    () => { throw new Error('private error'); },
  ]) {
    const {args, seen, metadata, document} = context({v2: true, claim});
    const original = hostedRecord({document, metadata, repoId: 77, mode: args.mode, includeCommands: false});
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL]);
    assert.equal(seen.requests[1].body, JSON.stringify(original));
  }
});

test('missing credentials and unsafe or pre-scoped token endpoints never receive a claim request', async () => {
  for (const url of [undefined, '', 'not a URL', 'http://pipelines.actions.githubusercontent.com/token',
    'https://actions.githubusercontent.com/token', 'https://evil.example/token',
    'https://pipelines.actions.githubusercontent.com.evil.example/token', 'https://user@pipelines.actions.githubusercontent.com/token',
    'https://a..actions.githubusercontent.com/token', 'https://-bad.actions.githubusercontent.com/token',
    'https://pipelines.actions.githubusercontent.com:8443/token', `${tokenURL}#fragment`, `${tokenURL}&audience=other`, tokenURL]) {
    const {args, seen} = context({v2: true});
    args.oidcRequest = url === undefined ? undefined : {url, token: url === tokenURL ? '' : 'request-token'};
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.audience, [reportsURL]);
    assert.deepEqual(seen.mints, []);
    assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
  }
});

test('a failed optional mint never retries or prevents a plain report', async () => {
  for (const mint of [
    () => { throw new Error('private failure'); },
    () => new Response('not-json'),
    ...[null, {}, {value: ''}, {value: 3}, {value: 'invalid value'}].map((body) => () => Response.json(body)),
    ...[302, 400, 401, 403, 429, 503].map((status) => () => new Response(null, {status})),
  ]) {
    const {args, seen} = context({v2: true, mint});
    assert.equal(await publishHosted(args), true);
    assert.equal(seen.mints.length, 1);
    assert.deepEqual(seen.masked, []);
    assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
    assert.equal(Object.hasOwn(JSON.parse(seen.requests[0].body), 'badge_snapshot'), false);
  }
});

test('the same deadline aborts a stalled mint or claim before sending the plain report', async (t) => {
  t.mock.timers.enable({apis: ['setTimeout']});
  for (const stage of ['mint', 'claim']) {
    let cancelled = false;
    const stall = ({signal}) => new Promise((_, reject) => {
      signal.addEventListener('abort', () => { cancelled = true; reject(signal.reason); }, {once: true});
      queueMicrotask(() => t.mock.timers.tick(3000));
    });
    const {args, seen} = context({v2: true, [stage]: stall});
    assert.equal(await publishHosted(args), true);
    assert.equal(cancelled, true);
    assert.equal(seen.mints.length, 1);
    assert.equal(seen.mints[0].signal.aborted, true);
    assert.deepEqual(seen.requests.map((r) => r.url), stage === 'mint' ? [reportsURL] : [claimURL, reportsURL]);
    assert.equal(Object.hasOwn(JSON.parse(seen.requests.at(-1).body), 'badge_snapshot'), false);
  }
});

test('only an explicit 400 on a snapshot retries once with the original v2 body', async (t) => {
  t.mock.method(Date, 'now', () => snapshot.as_of * 1000);
  for (const retry of [204, 400]) {
    let attempts = 0;
    const {args, seen} = context({v2: true, publish: () => {
      if (++attempts > 1) return {status: retry};
      return new Response(new ReadableStream({start(controller) { controller.error(new Error('error after headers')); }}), {status: 400});
    }});
    args.includeCommands = true;
    if (retry === 204) assert.equal(await publishHosted(args), true);
    else await assert.rejects(publishHosted(args), /hosted publication failed/);
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL, reportsURL]);
    assert.deepEqual(seen.audience, [reportsURL]);
    assert.equal(seen.mints.length, 1);
    const [, first, second] = seen.requests;
    const {badge_snapshot, ...original} = JSON.parse(first.body);
    assert.deepEqual(badge_snapshot, snapshot);
    assert.equal(second.body, JSON.stringify(original));
    assert.deepEqual(second.headers, first.headers);
    assert.equal(second.redirect, 'error');
    assert.notEqual(second.signal, first.signal);
  }
  for (const status of [401, 403, 409, 413, 429, 500, 503, null]) {
    const {args, seen} = context({v2: true, publish: () => {
      if (status === null) throw new Error('ambiguous result');
      return {status};
    }});
    await assert.rejects(publishHosted(args));
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL]);
    assert.deepEqual(JSON.parse(seen.requests[1].body).badge_snapshot, snapshot);
  }
  const {args, seen} = context({v2: true, claim: () => Response.json({}), publish: () => ({status: 400})});
  await assert.rejects(publishHosted(args), /hosted publication failed/);
  assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, reportsURL]);
});

test('a 400 removes breakdown first, keeping the original badge until a second explicit 400', async (t) => {
  t.mock.method(Date, 'now', () => snapshot.as_of * 1000);
  for (const statuses of [[204], [400, 204], [400, 400, 204], [400, 400, 400], [409], [400, 503]]) {
    let attempt = 0;
    const {args, seen, document} = context({publish: () => ({status: statuses[attempt++]})});
    addBreakdown(document.runs[0]);
    args.includeCommands = true;
    if (statuses.at(-1) === 204) assert.equal(await publishHosted(args), true);
    else await assert.rejects(publishHosted(args), /hosted publication failed/);
    assert.equal(seen.mints.length, 1);
    assert.deepEqual(seen.audience, [reportsURL]);
    assert.deepEqual(seen.requests.map((r) => r.url), [claimURL, ...statuses.map(() => reportsURL)]);
    const [, first, second, third] = seen.requests;
    const {breakdown, badge_snapshot, ...base} = JSON.parse(first.body);
    assert.equal(breakdown.jobs.mixed, 1);
    assert.deepEqual(badge_snapshot, snapshot);
    if (second) assert.deepEqual(JSON.parse(second.body), {...base, badge_snapshot: snapshot});
    if (third) assert.deepEqual(JSON.parse(third.body), base);
  }
  let attempt = 0;
  const {args, seen, document} = context({publish: () => ({status: ++attempt === 1 ? 400 : 204})});
  args.env.STOOP_REPORT = 'off';
  addBreakdown(document.runs[0]);
  assert.equal(await publishHosted(args), true);
  assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL, reportsURL]);
  const {breakdown, ...base} = JSON.parse(seen.requests[0].body);
  assert.equal(breakdown.jobs.stooped, 1);
  assert.equal(Object.hasOwn(base, 'badge_snapshot'), false);
  assert.deepEqual(JSON.parse(seen.requests[1].body), base);
});

test('job metrics opt-outs skip the claim but preserve opted-in hosted history', async () => {
  for (const setting of ['off', ' OFF ', 'false', '0', 'no', '', 'invalid']) {
    const {args, seen} = context({v2: true});
    args.env.STOOP_REPORT = setting;
    assert.equal(await publishHosted(args), true);
    assert.deepEqual(seen.audience, [reportsURL]);
    assert.deepEqual(seen.mints, []);
    assert.deepEqual(seen.requests.map((r) => r.url), [reportsURL]);
    assert.equal(Object.hasOwn(JSON.parse(seen.requests[0].body), 'badge_snapshot'), false);
  }
});

test('accepts a fork head only when the authenticated source run belongs to this repository', async () => {
  const c = context();
  c.args.source.event.workflow_run.head_repository = {id: 88, full_name: 'contributor/repo'};
  c.metadata.head_repository = {id: 88, full_name: 'contributor/repo'};
  assert.equal(await publishHosted(c.args), true);
  assert.doesNotMatch(c.seen.requests[0].body, /contributor/);
});

test('push labels require one readable, matching ref, including annotated tags', async () => {
  const head = {ref: 'refs/heads/release/private', object: {type: 'commit', sha}};
  const tag = {ref: 'refs/tags/release/private', object: {type: 'commit', sha}};
  const annotated = {ref: tag.ref, object: {type: 'tag', sha: 'b'.repeat(40)}};
  const metadata = {event: 'push', head_branch: 'release/private', head_sha: sha};
  const lookup = (heads, tags, tagData, fail) => async (endpoint, paginated) => {
    if (fail) throw new Error('permission or transport failure');
    if (endpoint.includes('/matching-refs/heads/')) { assert.equal(paginated, true); return [heads]; }
    if (endpoint.includes('/matching-refs/tags/')) { assert.equal(paginated, true); return [tags]; }
    return tagData;
  };
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([head], [])), 'branch');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([], [tag])), 'tag');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([], [annotated], {object: {type: 'commit', sha}})), 'tag');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([head], [tag])), 'other');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([], [])), 'other');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([{...head, object: {type: 'commit', sha: 'c'.repeat(40)}}], [])), 'other');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([], [annotated], {object: {type: 'tag', sha}})), 'other');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', lookup([], [], null, true)), 'other');
});

test('a moved branch remains a branch only when the source commit is an ancestor', async () => {
  const next = 'c'.repeat(40);
  const metadata = {event: 'push', head_branch: 'main', head_sha: sha};
  const api = (comparison) => async (endpoint) => {
    if (endpoint.includes('/matching-refs/heads/')) return [[{ref: 'refs/heads/main', object: {type: 'commit', sha: next}}]];
    if (endpoint.includes('/matching-refs/tags/')) return [[]];
    assert.equal(endpoint, `repos/owner/repo/compare/${sha}...${next}`);
    if (comparison instanceof Error) throw comparison;
    return comparison;
  };
  assert.equal(await resolvePushRef(metadata, 'owner/repo', api({status: 'ahead', base_commit: {sha}, merge_base_commit: {sha}})), 'branch');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', api({status: 'diverged', base_commit: {sha}, merge_base_commit: {sha: next}})), 'other');
  assert.equal(await resolvePushRef(metadata, 'owner/repo', api(new Error('not allowed'))), 'other');
});

test('optional push ref lookup failure preserves publishing without leaking the name', async () => {
  const c = context();
  c.metadata.event = 'push';
  c.metadata.pull_requests = [];
  const execute = c.args.execute;
  c.args.execute = async (cmd, args, options) => {
    if (args.includes('--paginate')) throw new Error('lookup denied');
    return execute(cmd, args, options);
  };
  assert.equal(await publishHosted(c.args), true);
  const body = JSON.parse(c.seen.requests[0].body);
  assert.equal(body.run.ref_kind, 'other');
  assert.doesNotMatch(JSON.stringify(body), /sensitive\/private-branch/);
});

test('push branch is projected only after both namespaces are checked', async () => {
  const c = context();
  c.metadata.event = 'push';
  c.metadata.pull_requests = [];
  const execute = c.args.execute;
  c.args.execute = async (cmd, args, options) => {
    if (args.includes('--paginate')) {
      const endpoint = args.at(-1);
      return {stdout: JSON.stringify([[...(endpoint.includes('/heads/') ?
        [{ref: 'refs/heads/sensitive/private-branch', object: {type: 'commit', sha}}] : [])]])};
    }
    return execute(cmd, args, options);
  };
  assert.equal(await publishHosted(c.args), true);
  assert.equal(JSON.parse(c.seen.requests[0].body).run.ref_kind, 'branch');
  assert.doesNotMatch(c.seen.requests[0].body, /sensitive\/private-branch/);
});

test('off and DO_NOT_TRACK never call GitHub, OIDC, or the hosted service', async () => {
  for (const changes of [{mode: 'off'}, {env: {...context().args.env, DO_NOT_TRACK: '1'}}]) {
    const {args, seen} = context({v2: true});
    assert.equal(await publishHosted({...args, ...changes}), false);
    assert.equal(seen.calls.length, 0);
    assert.equal(seen.audience.length, 0);
    assert.deepEqual(seen.mints, []);
    assert.equal(seen.requests.length, 0);
  }
});

test('refuses untrusted events, workflows, repositories, attempts and sha before upload', async () => {
  for (const mutate of [
    (c) => { c.args.mode = 'invalid'; },
    (c) => { c.document.repo = 'other/repo'; },
    (c) => { c.document.runs[0].savings.cost = null; },
    (c) => { c.args.env.GITHUB_EVENT_NAME = 'push'; },
    (c) => { c.args.env.GITHUB_WORKFLOW_REF = 'owner/repo/.github/workflows/stoop-report.yml@refs/heads/feature'; },
    (c) => { c.args.source.event.workflow_run.head_repository.full_name = 'fork/repo'; },
    (c) => { c.args.env.GITHUB_REPOSITORY_ID = '78'; },
    (c) => { c.metadata.run_attempt = 1; },
    (c) => { c.args.source.event.workflow_run.workflow_id = 45; },
    (c) => { c.args.source.event.repository.id = 78; },
    (c) => { c.metadata.head_sha = 'b'.repeat(40); },
    (c) => { c.metadata.repository.id = 78; },
    (c) => { c.document.runs[0].sha = 'b'.repeat(40); },
  ]) {
    const c = context({v2: true}); mutate(c);
    await assert.rejects(publishHosted(c.args));
    assert.equal(c.seen.requests.length, 0);
    assert.equal(c.seen.audience.length, 0);
    assert.deepEqual(c.seen.mints, []);
  }
});

test('rejects invalid measurements and caps optional commands', () => {
  const {metadata, document} = example();
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: true};
  document.runs[0].jobs[0].commands = Array.from({length: 1025}, (_, i) => ({key: `build/${i}`, decision: 'run'}));
  const record = hostedRecord(args);
  assert.equal(record.commands.length, 1024);
  assert.equal(record.truncated, true);
  document.runs[0].jobs[0].totals.skipped = 3;
  assert.throws(() => hostedRecord(args));
});
