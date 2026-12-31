// Builds a clickable, single-file preview of the hosted reports page (collector/internal/hosted)
// for a Relik: illustrative runs of a fictional repository, rendered by the Go presenter itself, and
// held in one HTML file that needs no network, storage or frame.
//
//   node site/test/support/report-preview.mjs <output.html outside the repository>
//
// Every page comes from dashboard.go through TestDashboardRenderFixtures, offline. The page's own
// script runs unchanged except for three narrow rewrites, each asserted by count: it reads the
// preview's route instead of location.pathname, and asks the preview for data.json and the sign-out
// answer instead of the network. Its questions are answered by report-backend.mjs, the service the
// browser tests put behind the page, carried into the preview as source: the filters, searches, order
// and pages work here because that answers them, and the page itself still has no code that could.
// Moving between the report and a run attempt's page rewrites the whole document with the presenter's
// markup for that page, so nothing of the last page lingers.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { reportBackend } from "./report-backend.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const HOSTED = join(ROOT, "collector", "internal", "hosted");
const PLATE = join(ROOT, "site", "static", "images", "03-ledge.webp");
// A dotted owner cannot exist on GitHub, and .test is reserved, so the name points at nobody. It is
// short enough that the page's heading does not break it mid-word at desktop widths.
const REPO = "example.test/aerie";
const BASE = `/${REPO}`;
const ISLAND = /<script type="application\/json" id="stoop-data">[\s\S]*?<\/script>/;

const out = process.argv[2] ? resolve(process.argv[2]) : null;
if (!out || !relative(ROOT, out).startsWith("..")) {
  console.error("usage: node site/test/support/report-preview.mjs <output.html outside the repository>");
  process.exit(2);
}

// ---------- illustrative runs: invented, deterministic, and consistent with their own totals ----------
function random(seed) {
  let s = seed >>> 0;
  return () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 4294967296);
}
const rnd = random(20261216);
const between = (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1));
const chance = (p) => rnd() < p;
const hex = (text, n) => createHash("sha256").update(`aerie illustrative ${text}`).digest("hex").slice(0, n);

const WORKFLOWS = { ci: [61840211, "CI"], release: [61840219, "Release"] };
// Each job is a list of command base durations in seconds; a command's identity is its place.
const CI_JOBS = [[42, 75, 190], [65, 310, 95], [120, 260, 380, 55], [35, 48], [140, 520], [90, 210, 150], [60, 400], [75, 180, 240], [30]];
const RELEASE_JOBS = [[180, 95], [260, 140, 60], [320], [75, 45]];
// The runner each job uses, by place: a mix of GitHub-hosted, Namespace and one self-hosted job, which
// stays unpriced. Classes and per-minute rates in millionths of a dollar copy src/report/price.rs
// (rate sheet stoop-rates/2); private is the rate for a private repository, public for a public one.
// The first sheet had no rate for the largest Namespace size, so older records leave it unpriced.
const RATES = {
  "github-linux-x64": { private: 6000, public: 0 },
  "github-macos": { private: 62000, public: 0 },
  "namespace-linux-amd64-2x4": { private: 2000, public: 2000 },
  "namespace-linux-amd64-4x8": { private: 4000, public: 4000 },
  "namespace-linux-amd64-8x16": { private: 8000, public: 8000, since: 2 },
};
const CI_RUNNERS = ["github-linux-x64", "namespace-linux-amd64-2x4", "namespace-linux-amd64-4x8", "github-linux-x64", "namespace-linux-amd64-8x16",
  "github-linux-x64", null, "namespace-linux-amd64-2x4", "github-linux-x64"];
const RELEASE_RUNNERS = ["github-macos", "github-macos", "github-macos", "github-linux-x64"];
// Runs are numbered from the newest. The newest name their runner sizes and what became of their jobs;
// the ones before them carry Full, Ran and a price and neither of those; and the oldest are version 1,
// with an older figure and no price, which the page leaves out of its totals.
const SIZED_FROM = 130;
const PRICED_FROM = 170;
const BRANCHES = ["feature/eyrie-sync", "fix/flaky-upload-test", "docs/runbook-links", "deps/bump-serde", "feature/cache-warmup", "fix/queue-timeout",
  "feature/ledger-export", "chore/lint-rules", "feature/offline-mode", "fix/date-parsing", "perf/shard-tests", "feature/webhook-retries"];
// How likely a command is skipped, and how many jobs the planner leaves out, for each kind of run.
const KINDS = {
  pr1: { skip: [0.15, 0.55], notRun: [0, 2] },
  pr2: { skip: [0.55, 0.8], notRun: [0, 3] },
  rerun: { skip: [0.88, 0.97], notRun: [0, 1] },
  queue: { skip: [0.7, 0.9], notRun: [0, 1] },
  main: { skip: [0.9, 0.99], notRun: [3, 6] },
  nightly: { skip: [0.05, 0.25], notRun: [0, 0] },
  tag: { skip: [0.4, 0.6], notRun: [0, 1] },
};

function measure(kind, jobs, conclusion) {
  const k = KINDS[kind];
  const skipRate = k.skip[0] + rnd() * (k.skip[1] - k.skip[0]);
  const t = { tracked: 0, partial: 0, unavailable: 0, untracked: 0, not_run: 0, pending: 0, commands: 0, skipped: 0, ran: 0, exited_early: 0, failed: 0, command_ms: 0, lookup_ms: 0, runner_ms: 0 };
  const counts = { projected_ms: 0, overlap_commands: 0, unknown: 0, unverified: chance(0.05) ? 1 : 0, conflicts: chance(0.015) ? 1 : 0 };
  // Two readings of the same commands. Full and Ran: each command's full work against the work that
  // ran, so Saved is exactly their difference. Older records instead carry the earlier net figure, which
  // took the skip's own time off and added job overhead for jobs not launched.
  const s = { planner_ms: 0, post_launch_ms: 0 };
  const legacy = { planner_ms: 0, post_launch_ms: 0 };
  const docsOnly = kind === "pr1" && chance(0.1);
  const leaveOut = docsOnly ? jobs.length - 2 : Math.min(jobs.length - 1, between(...k.notRun));
  const commands = [];
  const runners = jobs === CI_JOBS ? CI_RUNNERS : RELEASE_RUNNERS;
  // Saved time by runner class; null holds time on a runner with no published rate.
  const byClass = new Map();
  const credit = (j, ms) => byClass.set(runners[j], (byClass.get(runners[j]) ?? 0) + ms);
  const cmp = { without_ms: 0, with_ms: 0, matched: 0, unmatched: 0 };
  // What became of each job, counted once: only a successful job with a complete record is judged by its
  // commands, and the first job with a command that ran is the one that failed, when the run did.
  const outcomes = { full: 0, stooped: 0, mixed: 0, not_launched: 0, other: 0 };
  let broken = conclusion === "failure";
  const judge = (decisions) => {
    const n = (d) => decisions.filter((x) => x === d).length;
    if (broken && n("run")) {
      broken = false;
      return "other";
    }
    if (n("skip") === decisions.length) return "stooped";
    if (n("run") === decisions.length) return "full";
    return n("skip") + n("early") ? "mixed" : "other";
  };
  const pair = (cmd, full, work) => {
    cmd.without_ms = full;
    cmd.with_ms = work;
    cmp.without_ms += full;
    cmp.with_ms += work;
    cmp.matched += 1;
  };
  let wall = 0;
  jobs.forEach((job, j) => {
    if (j >= jobs.length - leaveOut) {
      t.not_run += 1;
      outcomes.not_launched += 1;
      if (chance(0.06)) {
        counts.unknown += 1;
        cmp.unmatched += job.length;
      } else {
        // A job left out runs nothing: its commands are Full at their recorded durations, and 0 of them Ran.
        const full = job.reduce((a, sec) => a + sec * 1000, 0);
        s.planner_ms += full;
        legacy.planner_ms += full + between(30000, 90000);
        credit(j, full);
        cmp.without_ms += full;
        cmp.matched += job.length;
      }
      return;
    }
    if (j === jobs.length - 1 && jobs === CI_JOBS) {
      t.untracked += 1;
      outcomes.other += 1;
      t.runner_ms += between(40000, 70000);
      return;
    }
    const state = chance(0.06) ? "partial" : chance(0.02) ? "unavailable" : "tracked";
    t[state] += 1;
    const decided = [];
    let jobMs = between(35000, 80000);
    job.forEach((sec, c) => {
      const prior = Math.round(sec * 1000 * (0.75 + rnd() * 0.5));
      const lookup = between(25, 380);
      const roll = rnd();
      const decision = roll < 0.015 ? "unknown" : roll < skipRate ? "skip" : chance(0.05) ? "early" : "run";
      const cmd = { cmd: hex(`${jobs === CI_JOBS ? "ci" : "release"} ${j}/${c}`, 32), decision, ms: null, lookup_ms: lookup, prior_ms: null };
      decided.push(decision);
      t.commands += 1;
      t.lookup_ms += lookup;
      if (decision === "run") {
        // A command that ran did the same work either way.
        cmd.ms = prior;
        cmd.prior_ms = chance(0.85) ? Math.round(prior * (0.85 + rnd() * 0.3)) : null;
        t.ran += 1;
        t.command_ms += prior;
        jobMs += prior;
        pair(cmd, prior, prior);
      } else if (decision === "early") {
        // An early exit ran part of the command: Full is the larger of its record and that part.
        cmd.ms = between(300, 2500);
        cmd.prior_ms = prior;
        t.exited_early += 1;
        t.command_ms += cmd.ms;
        const full = Math.max(prior, cmd.ms);
        s.post_launch_ms += full - cmd.ms;
        legacy.post_launch_ms += Math.max(0, prior - cmd.ms - lookup);
        credit(j, full - cmd.ms);
        jobMs += cmd.ms;
        pair(cmd, full, cmd.ms);
      } else if (decision === "skip") {
        t.skipped += 1;
        if (chance(0.03)) {
          counts.unknown += 1;
          cmp.unmatched += 1;
        } else {
          // A skip did none of the work: its recorded duration is Full, and none of it Ran.
          cmd.prior_ms = prior;
          s.post_launch_ms += prior;
          legacy.post_launch_ms += Math.max(0, prior - lookup);
          credit(j, prior);
          pair(cmd, prior, 0);
        }
      } else cmp.unmatched += 1;
      jobMs += lookup;
      commands.push(cmd);
    });
    outcomes[state === "tracked" ? judge(decided) : "other"] += 1;
    t.runner_ms += jobMs;
    wall = Math.max(wall, jobMs);
  });
  if (conclusion === "failure") t.failed = Math.min(1, t.ran);
  t.jobs = t.tracked + t.partial + t.unavailable + t.untracked + t.not_run + t.pending;
  const savings = { realized_ms: s.planner_ms + s.post_launch_ms, ...s, ...counts };
  if (savings.realized_ms !== cmp.without_ms - cmp.with_ms) throw new Error("illustrative Saved does not equal Full minus Ran");
  const older = { realized_ms: legacy.planner_ms + legacy.post_launch_ms, ...legacy, ...counts };
  return { totals: t, savings, older, commands, byClass, outcomes, comparison: cmp, wall: Math.max(wall, 60000) };
}

// The cost the reporter would publish for a run in a repository of this visibility, on one of its rate
// sheets: each class's saved time at its rate, floored to whole millionths of a dollar per class, then
// added up.
function costFor(byClass, realized, visibility, sheet) {
  const classes = [...byClass].filter(([cls, ms]) => cls !== null && ms > 0 && (RATES[cls].since ?? 1) <= sheet).map(([cls, ms]) => {
    const rate = RATES[cls][visibility];
    return { class: cls, usd_micros_per_minute: rate, realized_ms: ms, usd_micros: Math.floor((ms * rate) / 60000) };
  }).sort((a, b) => (a.class < b.class ? -1 : 1));
  const usd = classes.reduce((a, c) => a + c.usd_micros, 0);
  const priced = classes.reduce((a, c) => a + c.realized_ms, 0);
  return { classes, cost: { rates: `stoop-rates/${sheet}`, usd_micros: usd, priced_ms: priced, unpriced_ms: realized - priced, projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: 0 } };
}
const CLASSES = new Map();
const OUTCOMES = new Map();
const COMPARISONS = new Map();
const OLDER = new Map();

const END = Date.UTC(2026, 11, 15, 21) / 1000;
function history() {
  const START = END - 64 * 86400;
  const events = [];
  const working = (at) => ![0, 6].includes(new Date(at * 1000).getUTCDay());
  const daytime = (day) => START + day * 86400 + between(14, 23) * 3600 + between(0, 3599);
  let sha = 0;
  for (let n = 0; n < 62; n += 1) {
    let day = Math.floor((n * 63) / 62);
    while (!working(START + day * 86400) && day < 63) day += 1;
    const pr = 2140 + n;
    const branch = `${BRANCHES[n % BRANCHES.length]}${n >= BRANCHES.length ? `-${Math.floor(n / BRANCHES.length) + 1}` : ""}`;
    let at = daytime(day);
    const first = { kind: "pr1", at, ref: "pull_request", event: "pull_request", pr, branch, sha: sha++, wf: "ci" };
    events.push(first);
    if (chance(0.14)) events.push({ ...first, kind: "rerun", at: at + between(1800, 7200), rerunOf: first });
    if (chance(0.4)) {
      at += between(5400, 30000);
      events.push({ kind: "pr2", at, ref: "pull_request", event: "pull_request", pr, branch, sha: sha++, wf: "ci" });
    }
    if (chance(0.84)) {
      at += between(3600, 50000);
      const merged = sha++;
      events.push({ kind: "queue", at, ref: "merge_queue", event: "merge_group", pr, branch: `gh-readonly-queue/main/pr-${pr}-${hex(`base ${n}`, 40)}`, sha: merged, wf: "ci" });
      events.push({ kind: "main", at: at + between(600, 1500), ref: "branch", event: "push", pr: null, branch: "main", sha: merged, wf: "ci" });
    }
  }
  for (let day = 0; day < 64; day += 1) {
    const at = START + day * 86400 + 3 * 3600 + between(0, 900);
    if (working(at)) events.push({ kind: "nightly", at, ref: "branch", event: "schedule", pr: null, branch: "main", sha: sha++, wf: "ci" });
  }
  ["v3.11.0", "v3.12.0", "v3.12.1", "v3.13.0"].forEach((tag, i) => {
    events.push({ kind: "tag", at: START + (8 + i * 16) * 86400 + 17 * 3600, ref: "tag", event: "push", pr: null, branch: tag, sha: sha++, wf: "release" });
  });
  events.sort((a, b) => a.at - b.at);
  let id = 13870114200;
  const rows = [];
  for (const e of events) {
    if (e.at > END) continue;
    if (e.rerunOf) {
      e.id = e.rerunOf.id;
      e.attempt = 2;
    } else {
      id += between(11, 97);
      e.id = id;
      e.attempt = 1;
    }
    const c = rnd();
    const conclusion = e.kind === "rerun" || e.kind === "main" ? "success" : c < 0.87 ? "success" : c < 0.94 ? "failure" : c < 0.99 ? "cancelled" : "timed_out";
    const m = measure(e.kind, e.wf === "ci" ? CI_JOBS : RELEASE_JOBS, conclusion);
    const [workflowId, workflow] = WORKFLOWS[e.wf];
    const row = {
      v: 1, mode: "public",
      run: { id: e.id, attempt: e.attempt, workflow_id: workflowId, head_sha: hex(`commit ${e.sha}`, 40), event: e.event, ref_kind: e.ref,
        pr_number: e.pr, started_at: e.at, updated_at: e.at + Math.round(m.wall / 1000) + between(20, 90), conclusion },
      totals: m.totals, savings: m.savings, commands: m.commands, truncated: false, branch: e.branch, workflow,
    };
    CLASSES.set(row, m.byClass);
    OUTCOMES.set(row, m.outcomes);
    COMPARISONS.set(row, m.comparison);
    OLDER.set(row, m.older);
    rows.push(row);
  }
  return rows.reverse().slice(0, 200);
}

// ---------- pages through the Go presenter ----------
const ROWS = history();
const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
// Each view prices the same runs for its own visibility: GitHub-hosted time is free in public.
const unpaired = (commands) => commands.map(({ without_ms, with_ms, ...c }) => c);
const as = (mode) => ROWS.map((r, i) => {
  if (i >= PRICED_FROM) return { ...r, mode, savings: OLDER.get(r), commands: unpaired(r.commands) };
  const sized = i < SIZED_FROM;
  const { classes, cost } = costFor(CLASSES.get(r), r.savings.realized_ms, mode, sized ? 2 : 1);
  return { ...r, v: 2, mode, cost, comparison: { ...COMPARISONS.get(r) }, ...(sized ? { breakdown: { jobs: OUTCOMES.get(r), ...(classes.length ? { classes } : {}) } } : {}) };
});
// The service's clock, a little after the newest run.
const NOW = END + 1800;
const kept = { public: as("public"), private: as("private") };

function goRender(fixtures) {
  const dir = mkdtempSync(join(tmpdir(), "stoop-report-preview-"));
  try {
    for (const [name, data] of Object.entries(fixtures)) writeFileSync(join(dir, `${name}.input.json`), JSON.stringify(data));
    const run = spawnSync("go", ["test", "./internal/hosted", "-run", "^TestDashboardRenderFixtures$", "-count=1"], {
      cwd: join(ROOT, "collector"), encoding: "utf8",
      env: { ...process.env, STOOP_DASHBOARD_FIXTURES: dir, GOTOOLCHAIN: "local", GOPROXY: "off", GOFLAGS: "-mod=readonly" },
    });
    if (run.error || run.status !== 0) throw new Error(`the Go presenter did not render the preview:\n${run.error ?? ""}${run.stdout}${run.stderr}`);
    return Object.fromEntries(Object.keys(fixtures).map((name) => [name, readFileSync(join(dir, `${name}.html`), "utf8")]));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const fixtures = {};
for (const mode of ["public", "private"]) {
  // Like the fictional runs, the repository-wide reading is illustrative.
  // A report's filtered command times cannot supply a net badge reading.
  const badge = { as_of: NOW, jobs: 512, net_saved_ms: 162779999 };
  const service = reportBackend({ repo: REPO, mode, rows: kept[mode], now: NOW, badge });
  fixtures[`${mode}-history`] = service.page();
  for (const r of kept[mode]) fixtures[`${mode}-run-${r.run.id}-${r.run.attempt}`] = service.attempt(keyOf(r));
}
const rendered = goRender(fixtures);

// Each page is its mode's shell around one data island; the shells must not differ within a mode.
const shells = {};
const islands = { public: {}, private: {} };
for (const [name, html] of Object.entries(rendered)) {
  const [mode, kind, id, attempt] = name.split("-");
  const island = html.match(ISLAND);
  if (!island) throw new Error(`${name}: no data island`);
  const shell = html.replace(island[0], "\u0000");
  if (shells[mode] !== undefined && shells[mode] !== shell) throw new Error(`${name}: the ${mode} shell differs from the others`);
  shells[mode] = shell;
  islands[mode][kind === "history" ? "history" : `${id}/${attempt}`] = island[0];
}

// ---------- the page's own script, pointed at the preview ----------
const production = readFileSync(join(HOSTED, "dashboard.js"), "utf8");
const scriptTag = `<script>${production}</script>`;
function rewrite(text, from, to, times) {
  const n = text.split(from).length - 1;
  if (n !== times) throw new Error(`found ${n} of ${JSON.stringify(from)}, expected ${times}; check the preview's rewrites`);
  return text.replaceAll(from, to);
}
let dash = rewrite(production, "const path = location.pathname.replace(", "const path = __stoopPreviewPath().replace(", 1);
dash = rewrite(dash, "encodeURIComponent(location.pathname)", "encodeURIComponent(__stoopPreviewPath())", 1);
dash = rewrite(dash, "await fetch(", "await __stoopPreviewFetch(", 2);
// Scripts reach the Relik as blob: URLs, which a shell page without a declared charset decodes as
// windows-1252, so every script here is kept to ASCII with \u escapes.
const ascii = (s) => s.replace(/[\u0080-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
dash = ascii(dash);

// ---------- the preview's own layer: a note, a view switch, and the plate it sits on ----------
const plate = readFileSync(PLATE).toString("base64");
const NOTES = {
  public: "Public enrolled histories are open: anyone with the address can read them. Publication stays opt-in.",
  private: "Private histories require current GitHub Actions read access. Signing out ends the session and clears the report from the page.",
  signedout: "Opening a private report while signed out sends you to GitHub to sign in. This preview stops here and signs nobody in.",
};
const CSS = `
/* One slim line above the report: the plate as a thumbnail, what this is, and the view switch. The
   report's own figures are the first thing a reader sees. */
.pv { position: relative; isolation: isolate; overflow: hidden; display: flex; align-items: center; gap: 0.5rem 1rem;
  padding: 0.5rem var(--pad); background: var(--sky); border-bottom: 1px solid var(--line); }
.pv-img { position: relative; flex: none; width: 5.25rem; height: 2.9rem; margin: 0; overflow: hidden; }
.pv-img img { display: block; width: 100%; height: 100%; object-fit: cover; object-position: 50% 22%; filter: var(--photo); }
.pv-main { flex: 1 1 auto; min-width: 0; display: flex; align-items: center; flex-wrap: wrap; gap: 0.25rem 1.1rem; }
.pv-url { display: none; }
.pv-title { margin: 0; font: 600 1.1rem/1.1 var(--display); white-space: nowrap; }
.pv-note { flex: 1 1 15rem; margin: 0; font-size: 0.8125rem; line-height: 1.35; color: var(--soft); }
.pv-switch { display: inline-flex; flex-wrap: wrap; margin-left: auto; border: 1px solid var(--rule); background: var(--sheet); }
.pv-switch button { position: relative; min-height: 2.5rem; padding: 0.35rem 0.85rem; border: 0; border-right: 1px solid var(--line);
  background: transparent; font-size: 0.8125rem; font-weight: 500; }
.pv-switch button:last-child { border-right: 0; }
.pv-switch button:hover { background: var(--pale); }
.pv-switch button[aria-pressed="true"] { background: var(--deep); color: var(--sky); cursor: default; }
.pv-switch button[aria-pressed="true"]::after { content: ""; position: absolute; left: 0.85rem; right: 0.85rem; bottom: 0.3rem; height: 2px; background: var(--cere); }
.pv-label { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.pv-view { flex: 1 1 100%; margin: 0; font-size: 0.8125rem; color: var(--soft); }
.pv-cover { display: none; }
.pv--slim { background: var(--pale); }
.pv--slim .pv-img, .pv--slim .pv-note, .pv--slim .pv-view, .pv--slim .pv-title { display: none; }
.pv-slimnote { display: none; }
.pv--slim .pv-slimnote { display: block; margin: 0; font: 400 0.875rem/1.3 var(--mono); color: var(--soft); }
.pv--slim .pv-slimnote::before { content: ""; display: inline-block; width: 0.5rem; height: 0.5rem; margin-right: 0.45rem; background: var(--cere); }
.pv-sheet { width: min(42rem, calc(100vw - 2rem)); max-height: calc(100vh - 2rem); padding: 1.4rem; border: 1px solid var(--rule); border-radius: 2px;
  background: var(--sheet); color: var(--ink); }
.pv-sheet::backdrop { background: rgb(13 18 22 / 0.55); }
.pv-sheet-h { margin: 0 0 0.6rem; font: 600 1.5rem/1.1 var(--display); }
.pv-sheet p { margin: 0 0 0.8rem; }
.pv-sheet code { display: block; margin: 0 0 0.8rem; padding: 0.6rem 0.8rem; background: var(--pale); font: 0.875rem/1.45 var(--mono); overflow-wrap: anywhere; }
.pv-sheet pre { max-height: 46vh; overflow: auto; margin: 0 0 1rem; padding: 0.8rem; background: var(--pale); font: 0.8125rem/1.45 var(--mono); }
.pv-sheet .quiet { margin-top: 0.4rem; }
@media (max-width: 760px) and (min-height: 421px) {
  .pv { padding-top: 0.45rem; padding-bottom: 0.5rem; }
  .pv-img { display: none; }
  .pv-main { gap: 0.3rem 0.8rem; }
  .pv-note { flex-basis: 12rem; font-size: 0.75rem; }
  .pv-view { display: none; }
  .pv-switch { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); width: 100%; margin-left: 0; }
  .pv-switch button { min-height: 2.5rem; padding: 0.3rem 0.4rem 0.5rem; text-align: center; font-size: 0.75rem; line-height: 1.2; }
  .pv-switch button[aria-pressed="true"]::after { left: 0.6rem; right: 0.6rem; bottom: 0.25rem; }
}
/* A short screen, and the 600 by 315 cover a link preview captures: the plate is the whole first screen. */
@media (max-height: 420px) {
  .pv:not(.pv--slim) { display: flex; min-height: 100vh; padding-top: 1.2rem; padding-bottom: 1.2rem; }
  .pv:not(.pv--slim) .pv-main { display: none; }
  .pv:not(.pv--slim) .pv-cover { display: grid; gap: 0.35rem; max-width: 56%; }
  .pv:not(.pv--slim) .pv-img { position: absolute; z-index: -2; top: 0; right: 0; bottom: 0; width: 66%; height: auto; }
  .pv:not(.pv--slim)::before { content: ""; position: absolute; inset: 0; z-index: -1;
    background: linear-gradient(90deg, var(--sky) 0, var(--sky) 34%, color-mix(in srgb, var(--sky) 60%, transparent) 46%, transparent 62%); }
}
.pv-brand { display: flex; align-items: center; gap: 0.6rem; height: 1.45rem; color: var(--ink); }
.pv-brand svg { display: block; height: 100%; width: auto; }
.pv-brand .ink { fill: var(--ink); }
.pv-brand span { font: italic 500 1.2rem/1 var(--display); color: var(--slate); }
.pv-repo { margin-top: 0.5rem; font: 600 1.45rem/1.1 var(--display); overflow-wrap: anywhere; }
.pv-big { font: 600 3.6rem/0.95 var(--display); letter-spacing: -0.01em; margin-top: 0.3rem; }
.pv-unit { font-size: 0.875rem; color: var(--soft); }
.pv-tag { margin-top: 0.5rem; font: 400 0.75rem/1.3 var(--mono); color: var(--soft); }
.pv-tag::before { content: ""; display: inline-block; width: 0.5rem; height: 0.5rem; margin-right: 0.45rem; background: var(--cere); }
`;
const logo = shells.public.match(/<a class="lockup" href="https:\/\/stoop\.build\/" aria-label="stoop">([\s\S]*?)<\/a>/);
if (!logo) throw new Error("no lockup in the presenter's page");
const PLATE_HTML = `<aside class="pv" id="pv" aria-label="About this preview">
<figure class="pv-img" aria-hidden="true"><img src="data:image/webp;base64,${plate}" alt="" width="1536" height="1024"></figure>
<div class="pv-main">
<p class="pv-url">${`reports.stoop.build/${REPO}`.replaceAll("/", "/<wbr>")}</p>
<p class="pv-title">Stoop reports</p>
<p class="pv-slimnote">Illustrative data, made-up repository</p>
<p class="pv-note">Illustrative data for a made-up repository. Nothing here signs in, stores or sends anything.</p>
<span class="pv-label" id="pv-label">Show the report as</span>
<div class="pv-switch" role="group" aria-labelledby="pv-label">
<button type="button" data-pv-view="public" aria-pressed="true">Public report</button><button type="button" data-pv-view="private" aria-pressed="false">Private, signed in</button><button type="button" data-pv-view="signedout" aria-pressed="false">Private, signed out</button>
</div>
<p class="pv-view" id="pv-view">${NOTES.public}</p>
</div>
<div class="pv-cover" aria-hidden="true">
<span class="pv-brand">${logo[1]}<span>reports</span></span>
<span class="pv-repo">${REPO}</span>
<span class="pv-big" id="pv-big"></span>
<span class="pv-unit" id="pv-unit"></span>
<span class="pv-tag">Illustrative data, made-up repository</span>
</div>
</aside>`;

const SKIP = `<a class="skip" href="#main">Skip to the report</a>`;
const parts = {};
for (const mode of ["public", "private"]) {
  const shell = shells[mode];
  const [before, after] = shell.split("\u0000");
  if (after.split(scriptTag).length !== 2) throw new Error(`${mode}: the presenter's script is not dashboard.js as committed`);
  const [mid, end] = after.split(scriptTag);
  const pre = rewrite(rewrite(before, "</head>", `<style>${CSS}</style>\n</head>`, 1), SKIP, `${SKIP}\n${PLATE_HTML}`, 1);
  parts[mode] = { pre, mid, end };
}
if (parts.public.mid !== parts.private.mid || parts.public.end !== parts.private.end) throw new Error("the shells' tails differ between modes");

// ---------- the preview host: route, data.json, sign-out, links, and the run pages ----------
function host(D, reportBackend) {
  const st = { view: "public", page: "history" };
  const services = Object.fromEntries(Object.entries(D.kept).map(([mode, rows]) => [mode, reportBackend({ repo: D.repo, mode, rows, now: D.now })]));
  const RUN = /^#run-([0-9]+)-([0-9]+)$/;
  const SECTION = /^#[a-z][a-z-]{0,31}(?:\?|$)/;
  const byId = (id) => document.getElementById(id);
  const modeOf = () => (st.view === "public" ? "public" : "private");
  const blob = (text) => URL.createObjectURL(new Blob([text], { type: "text/javascript" }));
  const urls = { boot: blob("window.__stoopPreview.boot();"), dash: blob(D.dash), after: blob("window.__stoopPreview.after();") };
  const node = (tag, props, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props ?? {})) {
      if (k === "text") n.textContent = v;
      else n.setAttribute(k, v);
    }
    n.append(...kids.filter((k) => k !== null));
    return n;
  };

  window.__stoopPreviewPath = () => (st.page === "history" ? D.base : `${D.base}/runs/${st.page.replace("/", "/attempts/")}`);
  window.__stoopPreviewFetch = (url, init = {}) => {
    const u = String(url);
    if (u === "/auth/logout") {
      st.view = "signedout";
      paint();
      // The page clears its report on sign-out. An observer left by the page this document replaced
      // may still report one last time and look up the section list, so a hidden, empty one stays.
      if (!document.querySelector("[data-pv-stub]")) document.body.append(node("ul", { id: "section-links", hidden: "", "data-pv-stub": "" }));
      return Promise.resolve(new Response(null, { status: 200 }));
    }
    const data = `${D.base}/data.json`;
    if (u.startsWith(`${data}?`)) {
      const { status, body } = services[modeOf()].answer(
        u.slice(data.length), init.headers?.["x-stoop-search"] ?? null, init.headers?.["x-stoop-rates"] ?? null,
      );
      return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }));
    }
    return Promise.reject(new TypeError("This preview has no network."));
  };

  function write() {
    const p = D.parts[modeOf()];
    // Spelled in pieces so no tag appears in this script's own text, which the Relik shell rewrites.
    const scripts = [urls.boot, urls.dash, urls.after].map((src) => `<${"script"} src=${JSON.stringify(src)}></${"script"}>`).join("");
    document.open();
    document.write(p.pre + D.islands[modeOf()][st.page] + p.mid + scripts + p.end);
    document.close();
  }
  function paint() {
    const pv = byId("pv");
    if (!pv) return;
    pv.classList.toggle("pv--slim", st.page !== "history");
    for (const b of pv.querySelectorAll("[data-pv-view]")) b.setAttribute("aria-pressed", String(b.dataset.pvView === st.view));
    byId("pv-view").textContent = D.notes[st.view];
  }
  function onHash() {
    const m = RUN.exec(location.hash);
    const want = m ? `${m[1]}/${m[2]}` : "history";
    if (want === st.page || !D.islands[modeOf()][want]) return;
    st.page = want;
    setTimeout(write, 0);
  }
  function go(hash) {
    if (location.hash === hash) onHash();
    else location.hash = hash;
  }
  function sheet(title, ...body) {
    const close = node("button", { type: "button", class: "quiet", "data-pv-close": "" }, "Close");
    const d = node("dialog", { class: "pv-sheet", "aria-labelledby": "pv-sheet-h" }, node("p", { class: "pv-sheet-h", id: "pv-sheet-h", text: title }), ...body, close);
    d.addEventListener("close", () => d.remove());
    document.body.append(d);
    d.showModal();
    close.focus();
  }
  function rowFor(href) {
    const m = /\/runs\/([0-9]+)\/attempts\/([0-9]+)\/data\.json$/.exec(href);
    return m ? services[modeOf()].attempt(`${m[1]}/${m[2]}`) : null;
  }
  function onClick(e) {
    const view = e.target.closest("[data-pv-view]");
    if (view) {
      e.preventDefault();
      if (view.dataset.pvView !== st.view) {
        st.view = view.dataset.pvView;
        write();
      }
      return;
    }
    const closer = e.target.closest("[data-pv-close]");
    if (closer) {
      closer.closest("dialog").close();
      return;
    }
    const a = e.target.closest("a[href]");
    if (!a) return;
    const href = a.getAttribute("href");
    e.preventDefault();
    if (href.startsWith("#")) {
      if (location.hash === href) dispatchEvent(new HashChangeEvent("hashchange"));
      else location.hash = href;
      return;
    }
    if (href.startsWith("/auth/login")) {
      st.view = "private";
      write();
      return;
    }
    const run = href.startsWith(`${D.base}/runs/`) ? /\/runs\/([0-9]+)\/attempts\/([0-9]+)$/.exec(href) : null;
    if (run) return go(`#run-${run[1]}-${run[2]}`);
    if (href === D.base || href.startsWith(`${D.base}#`)) return go(href.slice(D.base.length) || "#top");
    if (href.endsWith("/data.json")) {
      const data = href === `${D.base}/data.json` ? services[modeOf()].answer("").body : rowFor(href);
      return sheet(a.textContent.trim(),
        node("p", { text: "Files cannot be downloaded from this preview. This is the JSON a live report gives for this link, at" }),
        node("code", { text: `https://reports.stoop.build${href}` }), node("pre", { text: JSON.stringify(data, null, 2) }));
    }
    const github = href.startsWith("https://github.com/");
    sheet(a.textContent.trim() || "A link out of the preview",
      node("p", { text: "This preview runs without a network, so links to other sites do not open from it. In a live report this link goes to:" }),
      node("code", { text: href }),
      github ? node("p", { text: `${D.repo} is invented, so this address does not exist on GitHub.` }) : null);
  }

  window.__stoopPreview = {
    boot() {
      document.addEventListener("click", onClick, true);
      addEventListener("hashchange", onHash);
      paint();
    },
    after() {
      const saved = byId("saved");
      if (saved && saved.textContent) {
        byId("pv-big").textContent = saved.textContent;
        byId("pv-unit").textContent = byId("saved-note").textContent;
      }
      // Signed out is the page's own sign-out, pressed for the reader.
      const out = byId("signout");
      if (st.view === "signedout" && out && !out.hidden) out.click();
      if (!SECTION.test(location.hash)) scrollTo(0, 0);
    },
  };
  window.__stoopPreview.boot();
  if (RUN.test(location.hash)) setTimeout(onHash, 0);
}

const DATA = { base: BASE, repo: REPO, parts, islands, kept, now: NOW, dash, notes: NOTES };
const literal = (s) => ascii(s.replace(/</g, "\\u003c"));
const first = parts.public;
const html = first.pre + islands.public.history + first.mid +
  `<script>(${host})(${literal(JSON.stringify(DATA))}, ${ascii(String(reportBackend))});</script><script>${dash}</script><script>window.__stoopPreview.after();</script>` + first.end;
// A chart's hatching is named inside its own document, as url(#...), and loads nothing.
for (const banned of [/http-equiv="Content-Security-Policy"/i, / src="(?!data:)/, /url\((?!["']?data:|#)/, /<script [^>]*src=/, /\bfetch\(/]) {
  if (banned.test(html)) throw new Error(`the preview holds ${banned}`);
}
for (const [, body] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
  if (/[^\x00-\x7f]/.test(body)) throw new Error("a script in the preview is not ASCII");
}
writeFileSync(out, html);
console.log(`${out}: ${(html.length / 1048576).toFixed(2)} MB, ${ROWS.length} illustrative run attempts, ${Object.keys(rendered).length} pages from the Go presenter`);
