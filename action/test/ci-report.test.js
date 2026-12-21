import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {ciReport} from '../src/ci-report.js';

function fixture() {
  return {schema: 'stoop.ci.report/1', repo: 'owner/repo', runs: [{id: 123, attempt: 2, pending: 1,
    savings: {realized_ms: 30, planner_ms: 10, post_launch_ms: 20, projected_ms: 40, overlap_commands: 1, unknown: 0, unverified: 0, conflicts: 0},
    jobs: [{coverage: 'complete', name: '| [x](https://evil)', totals: {commands: 2, ran: 0, skipped: 1, exited_early: 0, recorded: 1, failed: 0, would_skip: 0}},
      {coverage: 'pending', totals: null}]}]};
}
function harness(options = {}) {
  const inputs = {'github-token': 'a-secret-token', binary: '/local/stoop', 'retention-days': '7', ...options.inputs};
  const state = {calls: [], uploads: [], warnings: [], outputs: {}, summary: '', secrets: []};
  const coreApi = {
    getInput: (key) => inputs[key], setSecret: (value) => state.secrets.push(value),
    warning: (text) => state.warnings.push(text), setOutput: (key, value) => { state.outputs[key] = value; },
    async getIDToken(audience) { state.audience = audience; return 'fixture-oidc'; },
    summary: {addRaw(text) { state.summary += text; return this; }, async write() {}},
  };
  const artifact = {async uploadArtifact(name, files, root, settings) {
    state.uploads.push({name, files: [...files], root, settings, bodies: await Promise.all(files.map((f) => readFile(f, 'utf8')))});
    if (options.uploadFail) throw new Error('upload failed');
    return {id: 87};
  }};
  const installer = async (args) => { state.installArgs = args; return {shim: !!options.shim, file: '/installed/stoop'}; };
  const execute = async (file, args, extra) => {
    state.calls.push({file, args, env: extra.env});
    if (options.executeFail) throw new Error('tool failed');
    if (file === 'gh' && options.ghResponses) return {stdout: JSON.stringify(options.ghResponses[args[1]])};
    const output = args[args.indexOf('--output') + 1];
    if (args.includes('json')) await writeFile(output, JSON.stringify(options.report ?? fixture()));
    else if (!options.missingHtml) await writeFile(output, '<html>report</html>');
  };
  const env = {GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2',
    'INPUT_GITHUB-TOKEN': 'a-secret-token', ACTIONS_RUNTIME_TOKEN: 'runtime-secret', GITHUB_TOKEN: 'another-secret', ...options.env};
  const run = () => ciReport({env, coreApi, artifact, installer, execute, ...(options.publisher ? {publisher: options.publisher} : {}),
    fetcher: options.fetcher ?? (async () => { throw new Error('unexpected network'); })});
  return {state, run};
}

test('uploads exactly HTML and JSON for this attempt, and summarizes only fixed data', async () => {
  const {state, run} = harness();
  await run();
  assert.equal(state.uploads.length, 1);
  const upload = state.uploads[0];
  assert.equal(upload.name, 'stoop-ci-report-2');
  assert.deepEqual(upload.files.map((file) => file.slice(upload.root.length + 1)), ['stoop-ci-report.html', 'stoop-ci-report.json']);
  assert.deepEqual(upload.settings, {retentionDays: 7});
  assert.deepEqual(state.calls[0].args, ['report', 'ci', '--repo', 'owner/repo', '--run', '123:2', '--format', 'json', '--output', upload.files[1]]);
  assert.deepEqual(state.calls[1].args, ['report', 'ci', '--input', upload.files[1], '--format', 'html', '--output', upload.files[0]]);
  assert.equal(state.installArgs.env['INPUT_GITHUB-TOKEN'], undefined);
  assert.equal(state.installArgs.env.GITHUB_TOKEN, undefined);
  assert.equal(state.calls[0].env.GH_TOKEN, 'a-secret-token');
  assert.equal(state.calls[1].env.GH_TOKEN, undefined);
  assert.ok(state.calls.every((call) => !call.env['INPUT_GITHUB-TOKEN'] && !call.env.ACTIONS_RUNTIME_TOKEN &&
    !call.env.GITHUB_TOKEN && !call.args.join(' ').includes('a-secret-token')));
  assert.ok(!state.summary.includes('https://evil'));
  assert.match(state.summary, /2 total, 1 ran, 1 skipped, 1 recorded/);
  assert.match(state.summary, /Full \/ Stooped \/ Saved: no paired command timings available/);
  assert.match(state.summary, /Historical projection: 40 ms/);
  assert.match(state.summary, /1 job still running, including this one/);
  assert.match(state.summary, /https:\/\/github.com\/owner\/repo\/actions\/runs\/123\/artifacts\/87/);
  assert.equal(state.outputs['artifact-id'], '87');
  assert.deepEqual(state.secrets, ['a-secret-token']);
});

test('compares paired command work without wrapper overhead', async () => {
  for (const [without, spent, expected] of [[12000, 2000, '10 s'], [7, 7, '0 ms']]) {
    const report = fixture();
    report.runs[0].comparison = {without_ms: without, with_ms: spent, matched: 2, unmatched: 1};
    Object.assign(report.runs[0].savings, {realized_ms: without - spent, planner_ms: 0, post_launch_ms: without - spent, projected_ms: 0});
    const {state, run} = harness({report});
    await run();
    assert.match(state.summary, /Full \(estimate\) \| Stooped \| Saved/);
    assert.ok(state.summary.includes(`| ${expected} |`));
    assert.match(state.summary, /2 commands with both timings\. Missing pairs: 1/);
    assert.match(state.summary, /wrapper overhead is excluded/);
    assert.doesNotMatch(state.summary, /Historical projection|after launch|would skip/);
    assert.equal(state.warnings.length, 1);
  }
});

test('partial reports succeed, warn, and do not turn missing counts into exact totals', async () => {
  const report = fixture();
  report.runs[0].jobs[0].coverage = 'partial';
  report.runs[0].jobs[0].totals.exited_early = null;
  report.runs[0].savings.unknown = 1;
  report.runs[0].jobs[0].reason = 'malicious <script>reason</script>';
  const {state, run} = harness({report});
  await run();
  assert.equal(state.uploads.length, 1);
  assert.equal(state.warnings.length, 1);
  assert.match(state.summary, /incomplete counts/);
  assert.match(state.summary, /2 total, 1 ran/);
  assert.match(state.summary, /no paired command timings available/);
  assert.doesNotMatch(state.summary, /malicious|script/);
});

test('missing identity, invalid retention, shim and CLI failures prevent upload', async () => {
  for (const options of [{env: {GITHUB_RUN_ID: ''}}, {inputs: {'retention-days': '91'}}, {shim: true}, {executeFail: true}, {missingHtml: true}]) {
    const {state, run} = harness(options);
    await assert.rejects(run());
    assert.equal(state.uploads.length, 0);
    if (options.shim) assert.equal(state.calls.length, 0);
  }
});

test('rejects untrusted invalid report fields and mismatched attempts', async () => {
  for (const mutate of [
    (r) => { r.repo = 'other/repo'; },
    (r) => { r.runs[0].attempt = 1; },
    (r) => { r.runs[0].savings.realized_ms = 31; },
    (r) => { r.runs[0].savings.unknown = '<script>'; },
    (r) => { r.runs[0].comparison = {matched: 1, unmatched: 0, without_ms: 'bad', with_ms: 2}; },
    (r) => { r.runs[0].comparison = {matched: 0, unmatched: 1, without_ms: 2, with_ms: 2}; },
    (r) => { r.runs[0].comparison = {matched: 1, unmatched: 0, without_ms: 2, with_ms: 3}; },
    (r) => { r.runs[0].comparison = {matched: 1, unmatched: 0, without_ms: 50, with_ms: 10}; },
    (r) => { r.runs[0].jobs[0].coverage = '__proto__'; },
    (r) => { r.runs[0].jobs[0].totals.exited_early = -1; },
  ]) {
    const report = fixture(); mutate(report);
    const {state, run} = harness({report});
    await assert.rejects(run());
    assert.equal(state.uploads.length, 0);
  }
});

test('workflow_run reports the source attempt but links the artifact on the reporting run', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-ci-event-'));
  try {
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {full_name: 'owner/repo'}, workflow_run: {
      id: 123, run_attempt: 2, repository: {full_name: 'owner/repo'}}}));
    let called;
    const {state, run} = harness({env: {GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile,
      GITHUB_RUN_ID: '900', GITHUB_RUN_ATTEMPT: '9'}, inputs: {publish: 'private', 'publish-commands': 'true'},
      publisher: async (args) => { called = args; return true; }});
    await run();
    assert.equal(state.calls[0].args[state.calls[0].args.indexOf('--run') + 1], '123:2');
    assert.match(state.summary, /actions\/runs\/900\/artifacts\/87/);
    assert.ok(state.summary.includes('[Hosted history](https://reports.stoop.build/owner/repo)'));
    assert.ok(state.summary.includes('[Hosted run](https://reports.stoop.build/owner/repo/runs/123/attempts/2)'));
    assert.doesNotMatch(state.summary, /including this one/);
    assert.equal(called.mode, 'private');
    assert.equal(called.includeCommands, true);
    assert.equal(called.source.id, '123');
    assert.equal(state.uploads[0].name, 'stoop-ci-report-2-reporter-9');
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('report links preserve repositories whose owners collide with service routes', async () => {
  for (const repo of ['github/docs', 'Auth/login', 'v1/runs']) {
    const {state, run} = harness({env: {GITHUB_REPOSITORY: repo}, report: {...fixture(), repo},
      inputs: {publish: 'public'}, publisher: async () => true});
    await run();
    const base = `https://reports.stoop.build/github/${repo}`;
    assert.ok(state.summary.includes(`[Hosted history](${base})`));
    assert.ok(state.summary.includes(`[Hosted run](${base}/runs/123/attempts/2)`));
  }
});

test('publisher failure keeps artifact output and base summary while failing safely', async () => {
  const {state, run} = harness({publisher: async () => { throw new Error('sensitive service response'); }});
  await assert.rejects(run(), {message: 'hosted publication failed'});
  assert.equal(state.outputs['artifact-id'], '87');
  assert.match(state.summary, /actions\/runs\/123\/artifacts\/87/);
  assert.doesNotMatch(state.summary, /sensitive|Hosted history/);
});

test('hosted reporting uses the same accepted destination across transport configuration', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'stoop-hosted-transport-'));
  try {
    const sha = 'a'.repeat(40);
    const source = {id: 123, run_attempt: 2, workflow_id: 44, head_sha: sha,
      repository: {id: 77, full_name: 'owner/repo'}, head_repository: {id: 77, full_name: 'owner/repo'}};
    const eventFile = path.join(dir, 'event.json');
    await writeFile(eventFile, JSON.stringify({repository: {id: 77, full_name: 'owner/repo'}, workflow_run: source}));
    const report = fixture();
    report.runs[0].sha = sha;
    report.runs[0].savings.cost = {rates: 'stoop-rates/1', usd_micros: 0, priced_ms: 0, unpriced_ms: 30,
      projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: 40};
    const tokenURL = 'https://pipelines.actions.githubusercontent.com/token?api-version=2';
    const snapshot = {as_of: Math.floor(Date.now() / 1000), jobs: 41, net_saved_ms: -90};
    const metadata = {...source, event: 'pull_request', pull_requests: [], run_started_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:01:00Z', conclusion: 'success', status: 'completed'};
    const ghResponses = {'repos/owner/repo': {id: 77, full_name: 'owner/repo', default_branch: 'main', private: true},
      'repos/owner/repo/actions/runs/123/attempts/2': metadata};
    const variants = [
      {},
      {ACTIONS_CACHE_MODE: 'none'},
      {STOOP_RELAY: 'on', STOOP_PEER_RELAY: '1'},
      {STOOP_PASS_MODE: 'on', STOOP_PASS: '/private-input/relay.sock', STOOP_PASS_URL: 'https://pass.example.invalid'},
    ];
    for (const transport of variants) {
      const requests = [];
      const {state, run} = harness({report, ghResponses,
        inputs: {publish: 'private'},
        env: {...transport, GITHUB_EVENT_NAME: 'workflow_run', GITHUB_EVENT_PATH: eventFile,
          ACTIONS_ID_TOKEN_REQUEST_URL: tokenURL, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token',
          GITHUB_REPOSITORY_ID: '77', GITHUB_WORKFLOW_REF: 'owner/repo/.github/workflows/stoop-report.yml@refs/heads/main'},
        fetcher: async (url, options) => {
          requests.push({url, ...options});
          if (url.startsWith(tokenURL)) return Response.json({value: 'claim-token'});
          if (url.endsWith('/v1/claim')) return Response.json({badge_snapshot: snapshot});
          return {status: 204};
        }});
      await run();
      assert.deepEqual(requests.map((r) => r.url), [`${tokenURL}&audience=https%3A%2F%2Fmetrics.stoop.build`,
        'https://metrics.stoop.build/v1/claim', 'https://reports.stoop.build/v1/runs']);
      const write = requests[2];
      assert.equal(state.audience, write.url);
      assert.equal(write.method, 'POST');
      assert.equal(write.headers.authorization, 'Bearer fixture-oidc');
      assert.deepEqual(JSON.parse(write.body).badge_snapshot, snapshot);
      assert.doesNotMatch(write.body, /pass\.example|unavailable\.example|private-input|STOOP_PASS|ACTIONS_CACHE_MODE|request-token|claim-token/);
      assert.doesNotMatch(JSON.stringify([state.installArgs, state.calls, state.uploads, state.outputs, state.summary, state.warnings]),
        /ACTIONS_ID_TOKEN_REQUEST|request-token|claim-token|badge_snapshot|pipelines\.actions/);
      assert.match(state.summary, /\[Hosted history\]\(https:\/\/reports\.stoop\.build\/owner\/repo\)/);
      assert.match(state.summary, /\[Hosted run\]\(https:\/\/reports\.stoop\.build\/owner\/repo\/runs\/123\/attempts\/2\)/);
    }
  } finally { await rm(dir, {recursive: true, force: true}); }
});

test('upload failure fails the action without a summary', async () => {
  const {state, run} = harness({uploadFail: true});
  await assert.rejects(run());
  assert.equal(state.summary, '');
});
