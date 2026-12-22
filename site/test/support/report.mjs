// Renders src/report/report.html the way `stoop report ci` does, with small invented fixtures,
// for the report's browser test. The token loop and the JSON escaping follow src/report/mod.rs:
// every token is replaced, an unknown token is an error, and the embedded JSON has <, >, &,
// U+2028 and U+2029 written as \u escapes.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
export const TEMPLATE = join(ROOT, "src", "report", "report.html");
const bytes = (path) => readFileSync(join(ROOT, path));
const ASSETS = {
  ICON: () => bytes("assets/favicon-32.png").toString("base64"),
  LOGO: () => bytes("assets/stoop-logo-on-light.svg").toString("utf8"),
  MONO: () => bytes("site/static/fonts/IBMPlexMono-normal-400.woff2").toString("base64"),
  SANS: () => bytes("site/static/fonts/IBMPlexSans-normal-400.woff2").toString("base64"),
  PHOTO: () => bytes("site/static/images/04-city-800.webp").toString("base64"),
};

export const embed = (json) => json.replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

export function renderReport(data, { raw } = {}) {
  let template = readFileSync(TEMPLATE, "utf8");
  let html = "";
  const used = [];
  for (;;) {
    const at = template.indexOf("__STOOP_");
    if (at === -1) break;
    html += template.slice(0, at);
    const rest = template.slice(at + "__STOOP_".length);
    const close = rest.indexOf("__");
    if (close === -1) throw new Error("unclosed report token");
    const name = rest.slice(0, close);
    used.push(name);
    if (name === "DATA") html += raw ?? embed(JSON.stringify(data));
    else if (ASSETS[name]) html += ASSETS[name]();
    else throw new Error(`unknown report token ${name}`);
    template = rest.slice(close + 2);
  }
  return { html: html + template, used };
}

// ---------- invented fixtures: no real organisation, repository, run or job
export const REPO = "example/ci-sample";
export const HOSTILE = '</script><img src=x onerror="window.__pwned=1"><b>notify</b>';
const T0 = Date.parse("2026-11-02T09:00:00Z");
const at = (s) => new Date(T0 + s * 1000).toISOString().replace(".000Z", "Z");
export const key = (n) => `sh-${n.toString(16).padStart(20, "0")}`;
const jobUrl = (run, job) => `https://github.com/${REPO}/actions/runs/${run}/job/${job}`;

const totals = (over) => ({
  commands: 0, skipped: 0, ran: 0, recorded: 0, failed: 0, exited_early: 0, command_ms: 0, saved_ms: 0, lookup_ms: 0,
  mode: "on", store: "verified", full: false, would_skip: 0, would_skip_failed: 0, untraced: 0, ...over,
});
const cmd = (n, decision, extra = {}) => ({
  key: key(n), decision, reason: null, ms: null, source: "unknown", lookup_ms: null, prior_ms: null, replay: null, shared: null, guard: null, ...extra,
});
function job(id, name, family, needs, start, end, over = {}) {
  return {
    id, name, family, needs, scope: "ci", version: "0.17.0", conclusion: "success",
    started: start === null ? null : at(start), completed: end === null ? null : at(end),
    seconds: start === null || end === null ? null : end - start,
    coverage: "complete", totals: totals(), commands: [], guards: {}, warnings: [], ...over,
  };
}

// One pull request run with every kind of job the renderer distinguishes.
export function baselineRun() {
  const run = 9100000002;
  return {
    id: run, attempt: 1, event: "pull_request", workflow: "CI",
    sha: "3f2a9c1d0e4b5a69788796a5b4c3d2e1f0a9b8c7", checkout: "aa11bb22cc33dd44ee55ff6600778899aabbccdd",
    conclusion: "failure", started: at(0), completed: at(1120), warnings: ["Two jobs had no stoop totals line."],
    jobs: [
      job(101, "stoop plan", "stoop-plan", [], 5, 40, { totals: totals() }),
      job(102, "lint", "lint", ["stoop-plan"], 44, 98, {
        totals: totals({ commands: 2, skipped: 2, saved_ms: 5300, lookup_ms: 25 }),
        commands: [cmd(1, "skip", { prior_ms: 4000, lookup_ms: 12, replay: true }), cmd(2, "skip", { prior_ms: 1534, lookup_ms: 13, replay: false })],
      }),
      job(103, "typecheck", "typecheck", ["stoop-plan"], 45, 130, {
        totals: totals({ commands: 1, ran: 1, recorded: 1, command_ms: 812, published: 1 }),
        commands: [cmd(3, "run", { reason: "changed-input", ms: 812, source: "measured", lookup_ms: 9, shared: true })],
      }),
      job(104, "build", "build", ["stoop-plan"], 46, 300, {
        totals: totals({ commands: 3, skipped: 1, ran: 1, recorded: 1, exited_early: 1, command_ms: 45000, saved_ms: 900 }),
        commands: [
          cmd(4, "run", { reason: "changed-input", ms: 41250, source: "measured", shared: true }),
          cmd(5, "skip", { prior_ms: 900, replay: true }),
          cmd(6, "early", { reason: "another copy finished first" }),
        ],
      }),
      job(105, "test (1/6)", "test", ["build", "stoop-plan"], 310, 380, {
        totals: totals({ commands: 2, skipped: 2, saved_ms: 61000 }),
        commands: [cmd(7, "skip", { prior_ms: 31000, replay: true }), cmd(8, "skip", { prior_ms: 30000, replay: true })],
      }),
      job(106, "test (2/6)", "test", ["build", "stoop-plan"], 311, 690, {
        totals: totals({ commands: 2, ran: 2, recorded: 2, command_ms: 30000, store: "cold" }),
        commands: [cmd(9, "run", { reason: "no-candidate" }), cmd(10, "run", { reason: "changed-env" })],
      }),
      job(107, "test (3/6)", "test", ["build", "stoop-plan"], 312, 650, {
        totals: totals({ commands: 2, ran: 2, recorded: 2, command_ms: 28000 }),
        commands: [cmd(11, "run", { reason: "changed-input", ms: 20000, source: "measured" }), cmd(12, "run", { reason: "changed-input", ms: 8000, source: "derived" })],
      }),
      job(108, "test (4/6)", "test", ["build", "stoop-plan"], 313, 600, {
        coverage: "partial", version: "0.16.2",
        totals: { commands: 3, skipped: 1, ran: 2, mode: "on", store: "restored" },
        commands: [cmd(13, "skip", { prior_ms: 12000 })],
      }),
      job(109, "e2e", "e2e", ["build"], 305, 1050, {
        conclusion: "failure",
        totals: totals({ commands: 1, ran: 1, failed: 1, command_ms: 61000, guard_refused_commands: 1 }),
        commands: [cmd(14, "run", { reason: "forced", ms: 61000, source: "measured", guard: "refused by secret path guard (output/env-file: 2)" })],
        guards: { "output/env-file": 2 },
      }),
      job(110, "bench", "bench", ["build"], 306, 760, {
        totals: totals({ commands: 3, ran: 3, would_skip: 3, command_ms: 400000, mode: "shadow", record: false }),
        commands: [cmd(17, "run", { reason: "shadow" }), cmd(18, "run", { reason: "shadow" }), cmd(19, "run", { reason: "shadow" })],
      }),
      job(111, "docs", "docs", ["stoop-plan"], 47, 120, { coverage: "untracked", totals: null, version: null }),
      job(112, "package", "package", ["build"], 301, 396, { coverage: "unavailable", totals: null, warnings: ["The job log was not available."] }),
      job(113, "release", "release", ["e2e", "test"], null, null, { coverage: "not-run", conclusion: "skipped", totals: null, version: null }),
      job(114, HOSTILE, "notify", ["e2e"], 1052, 1110, { coverage: "partial", totals: null, commands: [cmd(15, "unknown")] }),
      job(115, "cleanup", null, null, 1060, 1080, { scope: null, totals: totals({ commands: 1, skipped: 1 }), commands: [cmd(16, "skip", { replay: true })] }),
    ],
    plan: {
      state: "active",
      warnings: [],
      entries: [
        { job: "test", name: "test (5/6)", key: "leg-5", decision: "skip", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000005) },
        { job: "test", name: "test (6/6)", key: "leg-6", decision: "skip", would_skip: true, reason: "proved", log: "https://evil.example/actions/runs/1/job/2" },
        { job: "build", name: "build", key: "leg-b", decision: "skip", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000004) },
        { job: "release", name: "release", key: "leg-r", decision: "skip", would_skip: true, reason: "proved", log: "javascript:alert(1)" },
        { job: "test", name: "test (1/6)", key: "leg-1", decision: "run", would_skip: false, reason: "changed-input", log: null },
        { job: "e2e", name: "e2e", key: "leg-e", decision: "run", would_skip: false, reason: "not gated", log: `https://pipelines.actions.githubusercontent.com/${REPO}/logs/9` },
      ],
    },
  };
}

// The merge queue run that followed it: some work skipped there, one key repeats, one job is new.
export function comparisonRun() {
  const base = baselineRun();
  const byName = new Map(base.jobs.map((j) => [j.name, structuredClone(j)]));
  const run = 9100000003;
  const offset = (iso) => (Date.parse(iso) - T0) / 1000;
  const shift = (j, id) => {
    const start = Math.round(2000 + offset(j.started) * 0.6);
    const end = Math.round(2000 + offset(j.completed) * 0.6);
    return { ...j, id, started: at(start), completed: at(end), seconds: end - start };
  };
  // saved_ms is given per job, as stoop's totals line reports it; it is not derived from prior_ms here.
  const counted = (commands, saved = 0) => totals({
    commands: commands.length,
    skipped: commands.filter((c) => c.decision === "skip").length,
    ran: commands.filter((c) => c.decision === "run").length,
    exited_early: commands.filter((c) => c.decision === "early").length,
    command_ms: commands.reduce((a, c) => a + (c.ms ?? 0), 0),
    saved_ms: saved,
  });
  const SAVED = { lint: 4100, typecheck: 640, build: 40800, "test (1/6)": 59000, "test (2/6)": 2900, "test (3/6)": 27000, "test (4/6)": 11500, cleanup: 300 };
  const set = (name, id, commands, over = {}) => ({ ...shift(byName.get(name), id), commands, totals: counted(commands, SAVED[name] ?? 0), ...over });
  return {
    id: run, attempt: 2, event: "merge_group", workflow: "CI",
    sha: "b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f80", checkout: null,
    conclusion: "success", started: at(2000), completed: at(2672), warnings: [],
    jobs: [
      set("stoop plan", 201, []),
      set("lint", 202, [cmd(1, "skip", { replay: true }), cmd(2, "skip", { replay: true })]),
      set("typecheck", 203, [cmd(3, "skip", { prior_ms: 812, replay: true })]),
      set("build", 204, [cmd(4, "skip", { prior_ms: 41000 }), cmd(5, "skip"), cmd(6, "run", { reason: "changed-input", ms: 300, source: "measured" })]),
      set("test (1/6)", 205, [cmd(7, "skip"), cmd(8, "skip")]),
      set("test (2/6)", 206, [cmd(9, "skip"), cmd(10, "run", { reason: "changed-env", ms: 1800, source: "measured" })]),
      set("test (3/6)", 207, [cmd(11, "skip"), cmd(12, "skip")]),
      set("test (4/6)", 208, [cmd(13, "skip")], { coverage: "complete", version: "0.17.0" }),
      { ...shift(byName.get("test (4/6)"), 209), name: "test (5/6)", commands: [cmd(13, "skip")], totals: counted([cmd(13, "skip")], 11500), coverage: "complete", version: "0.17.0" },
      set("e2e", 210, [cmd(14, "run", { reason: "forced", ms: 59000, source: "measured" })], { conclusion: "success", guards: {} }),
      { ...shift(byName.get("lint"), 211), name: "smoke", family: "smoke", needs: ["build"], commands: [cmd(20, "run", { reason: "no-candidate", ms: 640, source: "measured" })], totals: counted([cmd(20, "run", { ms: 640 })]) },
      set("cleanup", 212, [cmd(16, "skip")]),
    ],
    plan: {
      state: "shadow",
      warnings: [],
      entries: [
        { job: "test", name: "test (5/6)", key: "leg-5", decision: "run", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000005) },
        { job: "test", name: "test (6/6)", key: "leg-6", decision: "run", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000006) },
        { job: "e2e", name: "e2e", key: "leg-e", decision: "run", would_skip: false, reason: "changed-input", log: null },
      ],
    },
  };
}

export const singleReport = () => ({ schema: "stoop.ci.report/1", repo: REPO, runs: [baselineRun()] });
// Totals that report zero saved time: a genuine zero, which must read as zero rather than unknown.
export function zeroReport() {
  const run = baselineRun();
  run.id = 9100000010;
  run.plan = { state: "absent", warnings: [], entries: [] };
  run.warnings = [];
  run.jobs = run.jobs.filter((j) => [101, 103, 106, 107, 110].includes(j.id)).map((j) => ({
    ...j,
    totals: j.totals && { ...j.totals, saved_ms: 0, skipped: 0 },
    commands: j.commands.map((c) => ({ ...c, decision: "run", reason: c.reason ?? "no-candidate" })),
  }));
  return { schema: "stoop.ci.report/1", repo: REPO, runs: [run] };
}
export const comparisonReport = () => ({ schema: "stoop.ci.report/1", repo: REPO, runs: [baselineRun(), comparisonRun()] });

// A workflow job name that would close the chart if it were ever parsed as markup.
export const HOSTILE_FAMILY = "</svg><script>window.__pwned=1</script>";

// The same two runs as stoop now writes them: the planner's receipts carry the recorded time of
// their commands, the plan lists the jobs whose logs carried receipts, the queue run was still
// going when its own last job collected it, and each run has the savings record stoop computes.
// The records follow stoop's rules for these jobs:
// - PR run: planner 31,000 + 21,000 ms from leg-5; leg-6 and leg-r have no usable log (unverified);
//   a job named build started (conflict); jobs add 5,300 + 900 + 61,000 ms; test (4/6) skipped
//   with no saved_ms (unknown).
// - Queue run: shadow leg-e matches e2e, which ran its command (61,000 ms projected); shadow leg-5
//   matches test (5/6), which skipped its command itself (overlap); leg-6 matches no job (unverified).
export function savingsReport() {
  const a = baselineRun();
  a.observed = at(1130);
  a.pending = 0;
  a.plan.jobs = [101];
  const legs = {
    "leg-5": [{ key: key(21), ms: 31000 }, { key: key(22), ms: 21000 }],
    "leg-6": [{ key: key(23), ms: 9000 }],
    "leg-b": [{ key: key(4), ms: 41000 }],
    "leg-r": [{ key: key(24), ms: null }],
  };
  a.plan.entries = a.plan.entries.map((e) => ({ ...e, commands: legs[e.key] ?? null }));
  a.savings = { realized_ms: 119200, planner_ms: 52000, post_launch_ms: 67200, projected_ms: 0, overlap_commands: 0, unknown: 1, unverified: 2, conflicts: 1 };

  const b = comparisonRun();
  b.conclusion = "in_progress";
  b.completed = null;
  b.observed = at(2680);
  b.pending = 2;
  b.jobs = b.jobs.map((j) => (j.name === "smoke" ? { ...j, family: HOSTILE_FAMILY } : j));
  b.jobs.push(
    { id: 213, name: "summary", family: "summary", needs: ["e2e", "test"], scope: null, version: null, conclusion: "in_progress", started: at(2660), completed: null, seconds: null, coverage: "pending", reporter: true, totals: null, commands: [], guards: {}, warnings: [] },
    { id: 214, name: "deploy", family: "deploy", needs: ["summary"], scope: null, version: null, conclusion: "queued", started: null, completed: null, seconds: null, coverage: "pending", totals: null, commands: [], guards: {}, warnings: [] },
  );
  b.plan.jobs = [201];
  b.plan.entries = [
    { job: "test", name: "test (5/6)", key: "leg-5", decision: "run", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000005), commands: [{ key: key(13), ms: 12000 }] },
    { job: "test", name: "test (6/6)", key: "leg-6", decision: "run", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000006), commands: [{ key: key(23), ms: 9000 }] },
    { job: "e2e", name: "e2e", key: "leg-e", decision: "run", would_skip: true, reason: "proved", log: jobUrl(9100000001, 9200000010), commands: [{ key: key(14), ms: 61000 }] },
  ];
  b.savings = { realized_ms: 157740, planner_ms: 0, post_launch_ms: 157740, projected_ms: 61000, overlap_commands: 1, unknown: 0, unverified: 1, conflicts: 0 };
  return { schema: "stoop.ci.report/1", repo: REPO, runs: [a, b] };
}

// The same two runs with the runner cost and the job outcomes stoop now records. Every figure follows
// stoop's rule: a class's estimate is floor(time saved x its rate in millionths of a dollar a minute /
// 60,000), and a run's totals are the sums of its classes. The rates are the published ones in
// src/report/price.rs. A leg is priced by the runner it asked for, its declared_runner_class.
// - PR run, private: leg-5 asked for Namespace 4x8 (4,000/min), so the planner's 52,000 ms are 3,466.
//   lint and build saved 5,300 + 900 ms on GitHub Linux x64 (6,000/min): 620. typecheck ran on arm64
//   and saved nothing. e2e saved 61,000 ms on a self-hosted runner: not priced.
// - Queue run, private: all 157,740 ms on GitHub Linux x64: 15,774. The shadow projection on e2e
//   ran on the self-hosted runner, so all 61,000 projected ms are unpriced.
// A job has an outcome of its own when it succeeded with a complete record of at least one command.
// - PR run: typecheck, test (2/6), test (3/6) and bench ran in full; lint, test (1/6) and cleanup
//   stooped; build was mixed. Of the three omitted legs only leg-5 has a usable log, so one job was not
//   launched. The other seven of the 15 listed jobs ended some other way.
// - Queue run: e2e and smoke ran in full, seven jobs stooped, build and test (2/6) were mixed, and the
//   plan job and the two still running are other. Its planner only shadowed, so it left nothing out.
export const PRICED = {
  "github-linux-arm64": "GitHub-hosted Linux arm64",
  "github-linux-slim": "GitHub-hosted Linux slim",
  "github-linux-x64": "GitHub-hosted Linux x64",
  "github-macos": "GitHub-hosted macOS",
  "github-windows-arm64": "GitHub-hosted Windows arm64",
  "github-windows-x64": "GitHub-hosted Windows x64",
  "namespace-linux-amd64-2x4": "Namespace Linux amd64 2x4",
  "namespace-linux-amd64-4x8": "Namespace Linux amd64 4x8",
  "namespace-linux-amd64-8x16": "Namespace Linux amd64 8x16",
};
export const classRow = (id, rate, realized, projected = 0) => ({
  class: id, name: PRICED[id], usd_micros_per_minute: rate, realized_ms: realized,
  usd_micros: Math.floor((realized * rate) / 60000), projected_ms: projected, projected_usd_micros: Math.floor((projected * rate) / 60000),
});
export function costOf(classes, realized, projected, rates = "stoop-rates/2") {
  const priced = classes.reduce((a, c) => a + c.realized_ms, 0);
  const projectedPriced = classes.reduce((a, c) => a + c.projected_ms, 0);
  return {
    rates,
    usd_micros: classes.reduce((a, c) => a + c.usd_micros, 0), priced_ms: priced, unpriced_ms: realized - priced,
    projected_usd_micros: classes.reduce((a, c) => a + c.projected_usd_micros, 0), projected_priced_ms: projectedPriced, projected_unpriced_ms: projected - projectedPriced,
    classes,
  };
}
export function pricedReport() {
  const report = savingsReport();
  const [a, b] = report.runs;
  a.visibility = "private";
  b.visibility = "private";
  const aClass = { 101: "github-linux-x64", 102: "github-linux-x64", 103: "github-linux-arm64", 104: "github-linux-x64" };
  a.jobs = a.jobs.map((j) => ({ ...j, runner_class: aClass[j.id] ?? null }));
  a.plan.entries = a.plan.entries.map((e) => ({ ...e, declared_runner_class: { "leg-5": "namespace-linux-amd64-4x8", "leg-b": "github-linux-x64" }[e.key] ?? null }));
  a.outcomes = { full: 4, stooped: 3, mixed: 1, not_launched: 1, other: 7 };
  a.savings.cost = costOf([classRow("github-linux-arm64", 5000, 0), classRow("github-linux-x64", 6000, 6200), classRow("namespace-linux-amd64-4x8", 4000, 52000)], a.savings.realized_ms, a.savings.projected_ms);
  b.jobs = b.jobs.map((j) => ({ ...j, attempt: b.attempt, runner_class: j.name === "e2e" ? null : "github-linux-x64" }));
  b.plan.entries = b.plan.entries.map((e) => ({ ...e, declared_runner_class: e.key === "leg-e" ? null : "github-linux-x64" }));
  b.outcomes = { full: 2, stooped: 7, mixed: 2, not_launched: 0, other: 3 };
  b.savings.cost = costOf([classRow("github-linux-x64", 6000, 157740)], b.savings.realized_ms, b.savings.projected_ms);
  return report;
}
// The priced runs as rate table 1 recorded them, before stoop kept the runner a leg asked for or how
// its jobs ended. A leg names only its platform's class, GitHub Linux x64, and that is what priced it:
// the PR run's 52,000 planner ms sit with the 6,200 ms of lint and build, 58,200 ms for 5,820.
export function historicalReport() {
  const report = pricedReport();
  for (const run of report.runs) {
    delete run.outcomes;
    run.plan.entries = run.plan.entries.map(({ declared_runner_class, ...e }) => ({ ...e, runner_class: "github-linux-x64" }));
  }
  const [a, b] = report.runs;
  a.savings.cost = costOf([classRow("github-linux-arm64", 5000, 0), classRow("github-linux-x64", 6000, 58200)], a.savings.realized_ms, a.savings.projected_ms, "stoop-rates/1");
  b.savings.cost = costOf([classRow("github-linux-x64", 6000, 157740)], b.savings.realized_ms, b.savings.projected_ms, "stoop-rates/1");
  return report;
}
// The priced runs with Full and Ran command work, as stoop now records it (keys without_ms and
// with_ms). A command that ran does the same work either way, (d, d); a skip with prior D is (D, 0);
// an early exit is (max(D, p), p). Stoop's own lookup, restore and replay time is on neither side.
// - PR run: lint skips key 1 (4,000, 0) and key 2 (1,534, 0); typecheck key 3 ran (812, 812);
//   build key 4 ran (41,250, 41,250), key 5 skipped (900, 0), and key 6 exited late, after 2,500
//   ms against a 1,800 ms prior, so (2,500, 2,500). The omitted leg leg-5 adds (31,000, 0) and
//   (21,000, 0). Full 102,996, Ran 44,562, 8 paired, 11 other known commands unpaired.
//   Saved 58,434 = planner 52,000 + in-job 6,434, which the savings record and its cost carry:
//   GitHub Linux x64 6,434 ms (643) and Namespace 4x8 52,000 ms (3,466), nothing unpriced.
// - Queue run: command detail off, so only its totals: Full 170,940, Ran 13,200, 9 of 17,
//   Saved 157,740, its recorded savings.
export const COMPARE_PAIRS = { 1: [4000, 0], 2: [1534, 0], 3: [812, 812], 4: [41250, 41250], 5: [900, 0], 6: [2500, 2500] };
export function comparedReport() {
  const report = pricedReport();
  const [a, b] = report.runs;
  Object.assign(a.savings, { realized_ms: 58434, planner_ms: 52000, post_launch_ms: 6434 });
  a.savings.cost = costOf([classRow("github-linux-arm64", 5000, 0), classRow("github-linux-x64", 6000, 6434), classRow("namespace-linux-amd64-4x8", 4000, 52000)], a.savings.realized_ms, a.savings.projected_ms);
  a.jobs = a.jobs.map((j) => ({
    ...j,
    commands: j.commands.map((c) => {
      const p = COMPARE_PAIRS[parseInt(c.key.slice(3), 16)];
      return p ? { ...c, without_ms: p[0], with_ms: p[1] } : c;
    }),
  }));
  a.comparison = { without_ms: 102996, with_ms: 44562, matched: 8, unmatched: 11 };
  b.comparison = { without_ms: 170940, with_ms: 13200, matched: 9, unmatched: 8 };
  return report;
}

// The compared runs, with legs left out because an earlier job replayed a saved result. Each such leg
// links that job's log and cites the original recordings, one for each command that replayed, in order.
// - PR run, three legs verified: leg-5, both commands replayed from one recording; leg-6, two of three
//   replayed from two recordings; leg-d, whose log is the original job's. They add 52,000 + 15,000 +
//   3,000 ms to the 6,434 ms saved inside jobs: Saved 76,434, over 12 paired commands. Two more rest on a
//   replay and count for nothing, so stoop withholds their recordings: a job named build started
//   (conflict), and a package job has no evidence, so leg-p could be it (unverified, with leg-r).
//   Namespace 4x8 has 67,000 ms, GitHub Linux x64 9,434.
// - Queue run: its shadow planner would have left e2e out on a replay. Its figures do not change.
export const REPLAY = { log: jobUrl(9100000001, 9200000005), originals: ["9099999990/1", "9099999984/3"] };
export function replayReport() {
  const report = comparedReport();
  const [a, b] = report.runs;
  const [first, second] = REPLAY.originals;
  const leg = (job, name, key_, log, commands, over) => ({ job, name, key: key_, decision: "skip", would_skip: true, reason: "proved", log, commands, declared_runner_class: null, ...over });
  const cited = { "leg-5": { reused: [first, first] }, "leg-b": { reuse_withheld: true } };
  a.plan.entries = [
    ...a.plan.entries.filter((e) => e.key !== "leg-6").map((e) => ({ ...e, ...cited[e.key] })),
    leg("test", "test (6/6)", "leg-6", jobUrl(9100000001, 9200000006), [{ key: key(23), ms: 9000 }, { key: key(25), ms: 4000 }, { key: key(26), ms: 2000 }], { reused: [first, second], declared_runner_class: "namespace-linux-amd64-4x8" }),
    leg("lint", "lint (docs)", "leg-d", jobUrl(9100000001, 9200000007), [{ key: key(27), ms: 3000 }], { declared_runner_class: "github-linux-x64" }),
    leg("package", "package (arm64)", "leg-p", jobUrl(9100000001, 9200000008), [{ key: key(28), ms: 7000 }], { reuse_withheld: true }),
  ];
  a.outcomes = { full: 4, stooped: 3, mixed: 1, not_launched: 3, other: 7 };
  a.comparison = { without_ms: 120996, with_ms: 44562, matched: 12, unmatched: 11 };
  Object.assign(a.savings, { realized_ms: 76434, planner_ms: 70000, unverified: 2 });
  a.savings.cost = costOf([classRow("github-linux-arm64", 5000, 0), classRow("github-linux-x64", 6000, 9434), classRow("namespace-linux-amd64-4x8", 4000, 67000)], a.savings.realized_ms, a.savings.projected_ms);
  b.plan.entries = b.plan.entries.map((e) => (e.key === "leg-e" ? { ...e, reused: [first] } : e));
  return report;
}

// One run of a public repository: GitHub-hosted standard runners are free there.
export function publicReport() {
  const report = pricedReport();
  const a = report.runs[0];
  report.runs = [a];
  a.visibility = "public";
  a.savings.cost = costOf([classRow("github-linux-arm64", 0, 0), classRow("github-linux-x64", 0, 6200), classRow("namespace-linux-amd64-4x8", 4000, 52000)], a.savings.realized_ms, a.savings.projected_ms);
  return report;
}

// A run where most evidence is missing or malformed.
export function missingReport() {
  return {
    schema: "stoop.ci.report/1", repo: REPO,
    runs: [{
      id: 9100000009, attempt: 1, event: "push", workflow: "CI", sha: "not-a-sha", checkout: null, conclusion: "cancelled",
      started: null, completed: null, warnings: ["Logs for three jobs had expired."],
      jobs: [
        { id: 301, name: "build", family: "build", needs: [], scope: null, version: null, conclusion: "success", started: "2026-11-02T10:00:00Z", completed: null, seconds: null, coverage: "partial", totals: { commands: 4, skipped: 1, mode: "on" }, commands: [], guards: {}, warnings: [] },
        { id: 302, name: "test", family: "test", needs: null, scope: null, version: null, conclusion: "success", started: "yesterday", completed: null, seconds: null, coverage: "unavailable", totals: null, commands: [], guards: {}, warnings: [] },
        { id: 303, name: "lint", family: "lint", needs: ["build"], scope: null, version: null, conclusion: "success", started: null, completed: null, seconds: null, coverage: "unavailable", totals: null, commands: [{ key: key(40), decision: "run", reason: null, ms: 500, source: null, lookup_ms: null, prior_ms: null, replay: null, shared: null, guard: null }], guards: {}, warnings: [] },
        { id: 0, name: "dropped", family: "x", needs: [], commands: [] },
        { id: 301, name: "duplicate", family: "build", needs: [], coverage: "complete", commands: [] },
      ],
      plan: { state: "unknown", entries: [], warnings: ["Planner receipts were truncated."] },
    }],
  };
}
