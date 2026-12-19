import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {hostedRecord, publishHosted, resolvePushRef} from '../src/lib/hosted-publish.js';

const sha = 'a'.repeat(40);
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
function context() {
  const {metadata, document} = example();
  const event = {repository: {id: 77, full_name: 'owner/repo'}, workflow_run: {id: 123, run_attempt: 2, workflow_id: 44, head_sha: sha,
    repository: {id: 77, full_name: 'owner/repo'}, head_repository: {id: 77, full_name: 'owner/repo'}}};
  const env = {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_REPOSITORY_ID: '77', GITHUB_WORKFLOW_REF: 'owner/repo/.github/workflows/stoop-report.yml@refs/heads/main'};
  const seen = {calls: [], requests: [], audience: []};
  const execute = async (cmd, args, options) => {
    seen.calls.push({cmd, args, env: options.env});
    const response = args[1] === 'repos/owner/repo' ? {id: 77, full_name: 'owner/repo', default_branch: 'main'} : metadata;
    return {stdout: JSON.stringify(response)};
  };
  const coreApi = {async getIDToken(audience) { seen.audience.push(audience); return 'oidc-token'; }};
  const fetcher = async (url, options) => { seen.requests.push({url, ...options}); return {status: 204}; };
  const args = {env, coreApi, execute, fetcher, token: 'github-token', repo: 'owner/repo', source: {id: '123', attempt: '2', event}, document, mode: 'private', includeCommands: false};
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
  run.savings.cost = {rates: 'stoop-rates/1', usd_micros: 60, priced_ms: 20, unpriced_ms: 5,
    projected_usd_micros: 20, projected_priced_ms: 10, projected_unpriced_ms: 2, classes: [{name: 'private-class'}]};
  run.comparison = {without_ms: 75, with_ms: 50, matched: 3, unmatched: 0};
  Object.assign(run.jobs[0].commands[0], {without_ms: 50, with_ms: 50});
  Object.assign(run.jobs[0].commands[1], {without_ms: 15, with_ms: 0});
  const args = {document, metadata, repoId: 77, mode: 'private', includeCommands: true};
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

test('v2 accepts older cost-only records and rejects invalid comparison pairs', () => {
  const {metadata, document} = example();
  const run = document.runs[0];
  run.savings.cost = {rates: 'stoop-rates/1', usd_micros: 60, priced_ms: 20, unpriced_ms: 5,
    projected_usd_micros: 20, projected_priced_ms: 10, projected_unpriced_ms: 2};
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

test('publication uses only the fixed endpoint and authenticates exact source run', async () => {
  const {args, seen} = context();
  assert.equal(await publishHosted(args), true);
  assert.deepEqual(seen.calls.map((c) => c.args), [['api', 'repos/owner/repo'], ['api', 'repos/owner/repo/actions/runs/123/attempts/2']]);
  assert.ok(seen.calls.every((c) => c.env.GH_TOKEN === 'github-token' && !c.args.join(' ').includes('github-token')));
  assert.deepEqual(seen.audience, ['https://reports.stoop.build/v1/runs']);
  assert.equal(seen.requests[0].url, 'https://reports.stoop.build/v1/runs');
  assert.equal(seen.requests[0].headers.authorization, 'Bearer oidc-token');
  assert.doesNotMatch(seen.requests[0].body, /DO-NOT-UPLOAD|sensitive|PRIVATE-REASON|compile\/build|github-token|oidc-token/);
  assert.equal(JSON.parse(seen.requests[0].body).commands, null);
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
    const {args, seen} = context();
    assert.equal(await publishHosted({...args, ...changes}), false);
    assert.equal(seen.calls.length, 0);
    assert.equal(seen.audience.length, 0);
    assert.equal(seen.requests.length, 0);
  }
});

test('refuses untrusted events, workflows, repositories, attempts and sha before upload', async () => {
  for (const mutate of [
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
    const c = context(); mutate(c);
    await assert.rejects(publishHosted(c.args));
    assert.equal(c.seen.requests.length, 0);
    assert.equal(c.seen.audience.length, 0);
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
