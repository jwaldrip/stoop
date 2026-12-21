// The hosted reports dashboard (collector/internal/hosted/dashboard.*) in an isolated headless Chrome.
// Pages come from the Go presenter itself when a Go toolchain that can build the collector is on
// PATH, offline; otherwise from a mirror of its token assembly, and when Go is present the two are
// compared. Each page is served from inside the browser with its own Content-Security-Policy, and
// every other request is answered here or refused, so a load from the network fails the test. The page's
// clock is fixed, and its requests for older history are counted inside the page.
// Totals are compared exactly with sums computed here from the invented fixtures.
//
// STOOP_DASHBOARD_SHOTS=<directory outside the repository> also saves screenshots and the pages for
// review. STOOP_DASHBOARD_REQUIRE_GO=1 fails instead of falling back to the mirror.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { findChrome, launchChrome, newTarget } from "./support/chrome.mjs";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const HOSTED = join(ROOT, "collector", "internal", "hosted");
const ORIGIN = "http://reports.invalid";
const REPO = "example/widgets";
const HISTORY = `${ORIGIN}/${REPO}`;
// An owner named like one of the service's own paths keeps the "/github" prefix in every link.
const RESERVED_REPO = "github/widgets";
const RESERVED = `${ORIGIN}/github/${RESERVED_REPO}`;
const NEXT = "c2+older/=";
// The page reads the clock for its last-30-days figure. Every page here sees this instant, so the window
// is the same whenever the suite runs: 21 Nov to 20 Dec 2026 (UTC).
const NOW = "2026-12-20T12:00:00Z";
const DESKTOP = { width: 1440, height: 900, mobile: false };
const MOBILE = { width: 390, height: 844, mobile: true };
const SMALL = { width: 320, height: 640, mobile: true };
const HOSTILE = '</script><img src=x onerror="window.__pwned=1"><b>notify</b>';

// ---------- the presenter, mirrored: the same token loop, escaping and policy as dashboard.go
const file = (name) => readFileSync(join(HOSTED, name));
const sha = (s) => `sha256-${createHash("sha256").update(s).digest("base64")}`;
const escapeHTML = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&#34;", "'": "&#39;" })[c]);
const embed = (json) => json.replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
function inlineLogo(svg) {
  return svg
    .replace(/<\?xml[^>]*>/, "")
    .replace(/<title>[^<]*<\/title>/, "")
    .replace(/ width="\d+" height="\d+"/, "")
    .replace('role="img" aria-label="stoop"', 'aria-hidden="true" focusable="false"')
    .replaceAll('<path fill="#15181c"', '<path class="ink"')
    .trim();
}
// reportPath in paths.go: the history page's path for a repository.
function reportPath(name) {
  const [owner, repo] = name.split("/");
  return `${["auth", "v1", "github"].includes(owner.toLowerCase()) ? "/github/" : "/"}${owner}/${repo}`;
}
function mirror(history) {
  const css = file("dashboard.css").toString("utf8");
  const js = file("dashboard.js").toString("utf8");
  const tokens = {
    STYLE: css,
    SCRIPT: js,
    LOGO: inlineLogo(file("dashboard-logo.svg").toString("utf8")),
    FOG: file("dashboard-fog.webp").toString("base64"),
    REPO: escapeHTML(history.repo),
    MODE: history.mode === "public" ? "Public report" : "Private report",
    MODEKEY: history.mode,
    BASE: escapeHTML(reportPath(history.repo)),
    DATA: `<script type="application/json" id="stoop-data">${embed(JSON.stringify(history))}</script>`,
  };
  let template = file("dashboard.html").toString("utf8");
  let html = "";
  for (;;) {
    const at = template.indexOf("__DASHBOARD_");
    if (at === -1) break;
    html += template.slice(0, at);
    const rest = template.slice(at + "__DASHBOARD_".length);
    const close = rest.indexOf("__");
    const name = rest.slice(0, close);
    if (!(name in tokens)) throw new Error(`unknown dashboard token ${name}`);
    html += tokens[name];
    template = rest.slice(close + 2);
  }
  const csp = `default-src 'none'; script-src '${sha(js)}'; style-src '${sha(css)}'; img-src data:; connect-src 'self'; form-action 'none'; ` +
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
  return { html: html + template, csp, by: "mirror" };
}

// Renders every fixture through dashboard.go, offline. Returns null when no Go toolchain here can
// build the collector without downloading anything, and throws when Go builds but refuses a page.
function goRender(fixtures) {
  const dir = mkdtempSync(join(tmpdir(), "stoop-dashboard-"));
  try {
    for (const [name, history] of Object.entries(fixtures)) writeFileSync(join(dir, `${name}.input.json`), JSON.stringify(history));
    const run = spawnSync("go", ["test", "./internal/hosted", "-run", "^TestDashboardRenderFixtures$", "-count=1"], {
      cwd: join(ROOT, "collector"), encoding: "utf8",
      env: { ...process.env, STOOP_DASHBOARD_FIXTURES: dir, GOTOOLCHAIN: "local", GOPROXY: "off", GOFLAGS: "-mod=readonly" },
    });
    const said = `${run.stdout ?? ""}${run.stderr ?? ""}`;
    if (run.error || /GOTOOLCHAIN=local|GOPROXY=off|module lookup disabled|missing go\.sum entry|cannot find module/.test(said)) return null;
    if (run.status !== 0) throw new Error(`the Go presenter refused a fixture:\n${said}`);
    const out = {};
    for (const name of Object.keys(fixtures)) {
      out[name] = {
        html: readFileSync(join(dir, `${name}.html`), "utf8"),
        csp: JSON.parse(readFileSync(join(dir, `${name}.headers.json`), "utf8"))["content-security-policy"],
        headers: JSON.parse(readFileSync(join(dir, `${name}.headers.json`), "utf8")),
        by: "go",
      };
    }
    return out;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------- invented fixtures: no real organisation, repository, run, commit or command
const T0 = Date.UTC(2026, 10, 2) / 1000;
function random(seed) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}
const commit = (n) => createHash("sha1").update(`invented commit ${n}`).digest("hex");
const digest = (n) => createHash("sha256").update(`invented command ${n}`).digest("hex").slice(0, 32);
function record(o) {
  const totals = { tracked: 0, partial: 0, unavailable: 0, untracked: 0, not_run: 0, pending: 0, commands: 0, skipped: 0, ran: 0, exited_early: 0, failed: 0, command_ms: 0, lookup_ms: 0, runner_ms: 0, ...o.totals };
  totals.jobs = totals.tracked + totals.partial + totals.unavailable + totals.untracked + totals.not_run + totals.pending;
  const savings = { planner_ms: 0, post_launch_ms: 0, projected_ms: 0, overlap_commands: 0, unknown: 0, unverified: 0, conflicts: 0, ...o.savings };
  // o.price, when given, makes a version 2 record: Full and Stooped command work (unless o.compare is
  // false, in which case nothing is measured and Saved is 0), a price for Saved, and per-command pairs.
  // Without it the record is version 1, with its older net figure, which the page leaves out.
  const v2 = Boolean(o.price);
  let commands = o.commands ?? null;
  let comparison;
  if (v2 && o.compare === false) {
    savings.planner_ms = 0;
    savings.post_launch_ms = 0;
  } else if (v2) {
    if (commands) commands = commands.map(paired);
    comparison = compareOf(totals, savings, commands);
  }
  savings.realized_ms = savings.planner_ms + savings.post_launch_ms;
  const cost = v2 ? priceOf(savings, o.price) : undefined;
  return {
    v: v2 ? 2 : 1, mode: o.mode ?? "public",
    run: {
      id: o.id, attempt: o.attempt ?? 1, workflow_id: o.workflowId, head_sha: commit(o.id), event: o.event, ref_kind: o.ref,
      pr_number: o.pr ?? null, started_at: o.start, updated_at: o.start + 540, conclusion: o.conclusion ?? "success",
    },
    totals, savings, commands, truncated: o.truncated ?? false,
    branch: o.branch ?? null, workflow: o.workflow ?? null,
    ...(cost ? { cost } : {}),
    ...(comparison ? { comparison } : {}),
  };
}
// One command's Full and Stooped: a command that ran did the same work either way, a skip did none of
// it. Anything else, or a missing duration, stays unpaired.
function paired(c) {
  if (c.decision === "skip" && c.prior_ms !== null) return { ...c, without_ms: c.prior_ms, with_ms: 0 };
  if (c.decision === "run" && c.ms !== null) return { ...c, without_ms: c.ms, with_ms: c.ms };
  return c;
}
// Full and Stooped for a record, with Saved set to their difference. With a command list, the pairs are
// its commands' plus the jobs the planner did not launch; without one, every timed command that ran is
// Full and Stooped alike, and each skip or early exit adds its saving to Full.
function compareOf(totals, savings, commands) {
  if (commands) {
    const pairs = commands.filter((c) => Object.hasOwn(c, "without_ms"));
    savings.post_launch_ms = pairs.reduce((a, c) => a + c.without_ms - c.with_ms, 0);
    if (savings.post_launch_ms && !(totals.skipped + totals.exited_early)) totals.skipped = 1;
    const omitted = savings.planner_ms ? 1 : 0;
    return {
      without_ms: pairs.reduce((a, c) => a + c.without_ms, 0) + savings.planner_ms, with_ms: pairs.reduce((a, c) => a + c.with_ms, 0),
      matched: pairs.length + omitted, unmatched: commands.length - pairs.length,
    };
  }
  const matched = totals.skipped + totals.exited_early + totals.ran + (savings.planner_ms ? 1 : 0);
  if (!matched) {
    savings.planner_ms = 0;
    savings.post_launch_ms = 0;
    return { without_ms: 0, with_ms: 0, matched: 0, unmatched: savings.unknown };
  }
  const saved = savings.planner_ms + savings.post_launch_ms;
  return { without_ms: totals.command_ms + saved, with_ms: totals.command_ms, matched, unmatched: savings.unknown };
}
function priceOf(savings, { share, rate }) {
  const priced = Math.floor(savings.realized_ms * share);
  const projected = Math.floor(savings.projected_ms * share);
  return {
    rates: "stoop-rates/1", usd_micros: Math.floor((priced * rate) / 60000), priced_ms: priced, unpriced_ms: savings.realized_ms - priced,
    projected_usd_micros: Math.floor((projected * rate) / 60000), projected_priced_ms: projected, projected_unpriced_ms: savings.projected_ms - projected,
  };
}
const NAMES = { 101: "CI", 202: "Release", 303: "Nightly checks" };
function commandList(n, offset = 0) {
  const decisions = ["skip", "run", "skip", "early", "unknown", "skip"];
  return Array.from({ length: n }, (_, i) => ({
    cmd: digest(offset + i), decision: decisions[i % decisions.length],
    ms: i % decisions.length === 1 ? 4000 + i * 37 : i % 7 === 0 ? 0 : null,
    lookup_ms: i % 5 === 4 ? null : 40 + i,
    prior_ms: decisions[i % decisions.length] === "skip" ? 9000 + i * 113 : null,
  }));
}
function runs() {
  const rnd = random(20261216);
  const out = [];
  for (let i = 0; i < 124; i += 1) {
    const day = Math.floor((i * 59) / 124);
    const start = T0 + day * 86400 + 3600 * (7 + Math.floor(rnd() * 12)) + Math.floor(rnd() * 3600);
    const pick = rnd();
    const ref = pick < 0.55 ? "pull_request" : pick < 0.75 ? "merge_queue" : pick < 0.95 ? "branch" : pick < 0.98 ? "tag" : "other";
    const pr = 100 + Math.floor(rnd() * 60);
    const wfPick = rnd();
    const workflowId = wfPick < 0.7 ? 101 : wfPick < 0.85 ? 202 : 303;
    const commands = 10 + Math.floor(rnd() * 50);
    const skipped = Math.floor(commands * rnd() * 0.8);
    const early = rnd() < 0.2 ? Math.min(commands - skipped, 1 + Math.floor(rnd() * 3)) : 0;
    const ran = Math.max(0, commands - skipped - early - (rnd() < 0.1 ? 1 : 0));
    const c = rnd();
    const conclusion = c < 0.85 ? "success" : c < 0.93 ? "failure" : c < 0.97 ? "cancelled" : "timed_out";
    const o = {
      id: 7000000000 + i * 131, start, ref, workflowId,
      event: { pull_request: "pull_request", merge_queue: "merge_group", branch: "push", tag: "push", other: "schedule" }[ref],
      pr: ref === "pull_request" || ref === "merge_queue" ? pr : null,
      branch: { pull_request: `feature/widget-${pr}`, merge_queue: `gh-readonly-queue/main/pr-${pr}-${commit(i)}`, branch: "main", tag: "v1.4.0", other: "main" }[ref],
      workflow: i < 40 && workflowId === 303 ? null : NAMES[workflowId],
      conclusion,
      totals: {
        tracked: 4 + Math.floor(rnd() * 9), partial: rnd() < 0.1 ? 1 : 0, unavailable: rnd() < 0.04 ? 1 : 0, untracked: rnd() < 0.3 ? 1 : 0,
        not_run: rnd() < 0.2 ? 1 + Math.floor(rnd() * 2) : 0, pending: i === 123 ? 1 : 0,
        commands, skipped, ran, exited_early: early, failed: conclusion === "failure" ? Math.min(ran, 1) : 0,
        command_ms: ran * (5000 + Math.floor(rnd() * 60000)), lookup_ms: commands * (50 + Math.floor(rnd() * 400)), runner_ms: 0,
      },
      savings: {
        post_launch_ms: skipped + early > 0 ? skipped * (20000 + Math.floor(rnd() * 160000)) : 0,
        planner_ms: rnd() < 0.25 ? 60000 + Math.floor(rnd() * 420000) : 0,
        projected_ms: rnd() < 0.15 ? 30000 + Math.floor(rnd() * 270000) : 0,
        overlap_commands: rnd() < 0.1 ? 1 : 0,
        unknown: rnd() < 0.1 ? 1 + Math.floor(rnd() * 3) : 0,
        unverified: rnd() < 0.04 ? 1 : 0,
        conflicts: rnd() < 0.02 ? 1 : 0,
      },
    };
    o.totals.runner_ms = (o.totals.tracked + o.totals.partial + o.totals.unavailable + o.totals.untracked) * (480000 + Math.floor(rnd() * 1320000));
    // Every ninth record is version 1 (no price); the rest mix Namespace-rated, free public GitHub-hosted
    // and partly unpriced runs.
    if (i % 9 !== 4) o.price = { share: i % 5 === 0 ? 0.6 : 1, rate: i % 7 === 0 ? 0 : i % 2 ? 4000 : 2000 };
    // Some version 2 records come from a reporter before the comparison.
    if (i % 11 === 3) o.compare = false;
    if (i === 120) Object.assign(o, { ref: "pull_request", event: "pull_request", pr: 777, branch: HOSTILE, workflowId: 404, workflow: `${HOSTILE} \u2028 & co` });
    if (i === 115) Object.assign(o, { ref: "pull_request", event: "pull_request", pr: null });
    if (i === 110) { Object.assign(o.totals, { skipped: 0, exited_early: 0, ran: commands }); Object.assign(o.savings, { post_launch_ms: 0, planner_ms: 0, unknown: 2 }); }
    if (i === 105) { Object.assign(o.totals, { skipped: 0, exited_early: 0, ran: commands }); Object.assign(o.savings, { post_launch_ms: 0, planner_ms: 0, projected_ms: 0, unknown: 0, unverified: 0, conflicts: 0 }); }
    if (i === 100) o.commands = commandList(12);
    if (i === 95) o.commands = [];
    if (i === 90) Object.assign(o, { ref: "branch", event: "push", pr: null, branch: null });
    if (i === 85) Object.assign(o, { workflowId: 101, workflow: null });
    out.push(record(o));
  }
  return out;
}
const ALL = runs();
const newest = (a, b) => b.run.started_at - a.run.started_at || b.run.attempt - a.run.attempt;
const SORTED = ALL.slice().sort(newest);
const PAGE1 = SORTED.slice(0, 84);
const PAGE2 = [...SORTED.slice(84), PAGE1[83]];
const page = (rows, next, extra = {}) => ({ schema: "stoop.hosted.history/1", repo: REPO, mode: "public", rows, next, ...extra });
const SINGLE = { ...ALL[100], commands: commandList(1024, 5000), truncated: true };
// A later read of the first page: one run newer than any above, and the oldest of PAGE1 gone.
const NEWER = record({
  id: 7000999001, start: SORTED[0].run.started_at + 3600, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 5, commands: 10, skipped: 4, ran: 6, command_ms: 90000, lookup_ms: 700, runner_ms: 3000000 },
  savings: { post_launch_ms: 240000 },
});
// A 300 ms skip on a runner at $0.002 a minute: ten millionths of a dollar, never shown as $0.00.
const TINY = record({
  id: 7000999101, start: T0 + 86400, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 1, skipped: 1, lookup_ms: 40 }, savings: { post_launch_ms: 300 }, price: { share: 1, rate: 2000 },
});
// Runs like those whose commands the reporter could not time: every one measured and every saved minute
// priced, with commands that ran but carry no timings, in a job that was then partly read.
const UNTIMED = Array.from({ length: 5 }, (_, i) => record({
  id: 7000999201 + i, start: T0 + 86400 * (2 + i), ref: "pull_request", event: "pull_request", pr: 900 + i, workflowId: 101,
  branch: `feature/untimed-${i}`, workflow: "CI",
  totals: { tracked: 3, partial: 1, commands: 12, skipped: 4, ran: 6, command_ms: 240000, lookup_ms: 900, runner_ms: 3600000 },
  savings: { post_launch_ms: 180000 + i * 30000, unknown: 1 + (i % 3) },
  price: { share: 1, rate: 2000 },
}));
const FRESH = page([NEWER, ...PAGE1.slice(0, 83)], "c3-fresh");
const PRIVATE = ALL.slice(118, 121).map((r) => ({ ...r, mode: "private", branch: r.branch === HOSTILE ? "feature/private" : r.branch, workflow: "CI" }));
// A current history: the shadow setting is gone, so no record in view carries an estimate.
const noShadow = (r) => {
  const savings = { ...r.savings, projected_ms: 0, overlap_commands: 0 };
  return r.cost ? { ...r, savings, cost: { ...r.cost, projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: 0 } } : { ...r, savings };
};
const CURRENT = PAGE1.slice(0, 30).map(noShadow);
// ---------- older pages, as the service serves them: newest first, twenty to a page, each page's cursor
// naming the next. The first page is the page's own data island; the rest are asked for by cursor.
const CHAIN = Array.from({ length: Math.ceil(SORTED.length / 20) }, (_, i) => SORTED.slice(i * 20, i * 20 + 20));
const chainPage = (i) => page(CHAIN[i], i + 1 < CHAIN.length ? `p${i + 1}` : null);
// The chain page a request asks for by cursor, or -1 for any other request.
const chainIndex = (url) => (url.startsWith(`${HISTORY}/data.json?before=p`) ? Number(url.slice(`${HISTORY}/data.json?before=p`.length)) : -1);
// A read of the first page after a cursor went stale: one run newer than any above, and the last of the first page gone.
const FRESH_CHAIN = page([NEWER, ...CHAIN[0].slice(0, 19)], "p1");
const PRIVATE_CHAIN = CHAIN.map((rows) => rows.map((r) => ({ ...r, mode: "private", branch: r.branch === HOSTILE ? "feature/private" : r.branch, workflow: "CI" })));
// Pages that never end: one run attempt to a page, every page naming another.
const endlessRow = (i) => record({
  id: 7200000000 + i, start: T0 + 86400 * 10 - i * 600, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 1, skipped: 1, lookup_ms: 40 }, savings: { post_launch_ms: 1000 + i }, price: { share: 1, rate: 2000 },
});
const endlessPage = (i) => page([endlessRow(i)], `e${i + 1}`);
// The last 30 UTC days are the 30 dates that end today by the page's own clock (NOW), and an attempt belongs
// to the day it started. These sit at the window's edges, each with a Saved of its own, so a sum names
// the attempts it holds.
const TODAY = Math.floor(Date.parse(NOW) / 86400000);
const FIRST = TODAY - 29;
const edge = (id, start, saved) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 4, skipped: 2, ran: 2, command_ms: 20000, lookup_ms: 100, runner_ms: 600000 },
  savings: { post_launch_ms: saved }, price: { share: 1, rate: 2000 },
});
const EDGE = {
  tomorrow: edge(7300000001, (TODAY + 1) * 86400 + 3600, 11000),
  today: edge(7300000002, TODAY * 86400 + 7200, 22000),
  first: edge(7300000003, FIRST * 86400 + 60, 33000),
  before: edge(7300000004, FIRST * 86400 - 60, 44000),
  // Exactly the window's first second: not before it.
  onTheEdge: edge(7300000005, FIRST * 86400, 55000),
};
const EDGES = [EDGE.tomorrow, EDGE.today, EDGE.first, EDGE.before].sort(newest);
// Attempts of every kind that can start inside the window. The line for the window counts only an attempt with
// a command that has both timings, and says how many it left out, so each kind is here:
// - a run the reporter could pair, with a Saved of its own (edge above);
// - a run whose comparison holds only commands without both timings, as the reporter emits when none has a pair
//   (src/report/savings.rs: matched 0, unmatched N): the attempt's own page says "Not measured";
// - a run whose commands all ran, so Full and Stooped are the same: a measured zero, which is not unmeasured;
// - a version 1 record and a version 2 record that carries no comparison: no timings at all.
const inWindow = (day, secs = 3600) => (FIRST + day) * 86400 + secs;
const unpairedRun = (id, start) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 3, lookup_ms: 90, runner_ms: 600000 }, savings: { unknown: 3 }, price: { share: 1, rate: 2000 },
  commands: [0, 1, 2].map((n) => ({ cmd: digest(9100 + n), decision: "unknown", ms: null, lookup_ms: null, prior_ms: null })),
});
const zeroRun = (id, start) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 1, ran: 1, command_ms: 5000, lookup_ms: 40, runner_ms: 600000 }, price: { share: 1, rate: 2000 },
  commands: [{ cmd: digest(9200), decision: "run", ms: 5000, lookup_ms: 40, prior_ms: null }],
});
const olderRun = (id, start) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 2, skipped: 1, ran: 1, command_ms: 4000, lookup_ms: 50, runner_ms: 300000 }, savings: { post_launch_ms: 77000 },
});
const bareRun = (id, start) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 2, ran: 2, command_ms: 4000, lookup_ms: 50, runner_ms: 300000 }, price: { share: 1, rate: 2000 }, compare: false,
});
// A comparison with nothing counted in it: no command was listed, so none has both timings and none is unpaired
// either. A reporter that counts commands never emits one, and the page reads it as measuring nothing.
const emptyRun = (id, start) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 0, lookup_ms: 0, runner_ms: 600000 }, price: { share: 1, rate: 2000 }, commands: [],
});
const MIX = {
  paired: [edge(7400000001, inWindow(5), 22000), edge(7400000002, inWindow(20), 33000)],
  unpaired: [unpairedRun(7400000003, inWindow(10)), unpairedRun(7400000004, inWindow(11, 7200))],
  older: olderRun(7400000005, inWindow(12)),
  bare: bareRun(7400000006, inWindow(14)),
  zero: zeroRun(7400000007, inWindow(7)),
  before: edge(7400000008, FIRST * 86400 - 3600, 44000),
  tomorrow: edge(7400000009, (TODAY + 1) * 86400 + 60, 11000),
};
const windowPage = (...rows) => page(rows.flat().sort(newest), null);
// The README badge as a CI report read it (badge_snapshot): when it was read, how many CI jobs it counted, and its
// signed figure in milliseconds, carried by the attempt whose report read it. Readings overlap, so the page shows
// the newest one loaded and never adds them up.
const NOW_S = Date.parse(NOW) / 1000;
const withReading = (r, asOf, ms, jobs = 340) => ({ ...r, badge_snapshot: { as_of: asOf, jobs, net_saved_ms: ms } });
// 1 h 12 m and a second, read two minutes before the page's clock, beside attempts that carry none.
const READ = withReading(MIX.paired[0], NOW_S - 120, 4321000);
// Three readings on one page. The newest is on an attempt that started earlier than another's, and it is neither
// the largest figure nor the first row: the page shows it alone.
const READINGS = [
  withReading(MIX.paired[1], NOW_S - 3 * 86400, 600000, 290),
  withReading(MIX.paired[0], NOW_S - 3600, 7559999, 412),
  withReading(MIX.zero, NOW_S - 12 * 86400, 120000, 77),
];
// Pages of history whose newest reading is on the second page: an attempt that started earlier, whose report was
// read later. The first page holds a reading ten days old, and the last page an older one still.
const READING_CHAIN = [
  [withReading(edge(7800000001, inWindow(27), 10000), NOW_S - 10 * 86400, 600000, 120), edge(7800000002, inWindow(26), 12000)],
  [withReading(edge(7800000003, inWindow(15), 14000), NOW_S - 600, 7559999, 412), edge(7800000004, inWindow(14), 16000)],
  [withReading(edge(7800000005, inWindow(4), 18000), NOW_S - 20 * 86400, -300, 51)],
].map((rows) => rows.slice().sort(newest));
const readingPage = (i) => page(READING_CHAIN[i], i + 1 < READING_CHAIN.length ? `r${i + 1}` : null);
const readingIndex = (url) => (url.startsWith(`${HISTORY}/data.json?before=r`) ? Number(url.slice(`${HISTORY}/data.json?before=r`.length)) : -1);
// The README badge's own cases, and the value each one draws (collector/badge/cases.json and golden/*.svg).
const BADGE_DIR = join(ROOT, "collector", "badge");
const BADGE_CASES = JSON.parse(readFileSync(join(BADGE_DIR, "cases.json"), "utf8")).filter((c) => c.kind === "ci" && c.net_ms !== null).map((c) => ({
  name: c.name, ms: c.net_ms,
  value: [...readFileSync(join(BADGE_DIR, "golden", `${c.name}.svg`), "utf8").matchAll(/lengthAdjust="spacing">([^<]*)<\/text>/g)][1][1],
}));
// The badge's steps at their edges and at the ends of the safe range, as the page words them.
const READING_EDGES = {
  1: "under 1 minute saved, net", 59999: "under 1 minute saved, net", 60000: "1 m saved, net", 3599999: "59 m saved, net",
  3600000: "1 h saved, net", 7559999: "2 h 5 m saved, net", 90061000: "25 h 1 m saved, net",
  [Number.MAX_SAFE_INTEGER]: "2,501,999,792 h 59 m saved, net", [-1]: "no net saving", [-Number.MAX_SAFE_INTEGER]: "no net saving",
};
// Breakdown lines and days whose runs measured nothing, beside ones that did: a run of another workflow and two runs
// of one pull request with no command that has both timings, and a measured zero.
const retag = (r, run, extra = {}) => ({ ...r, run: { ...r.run, ...run }, ...extra });
const WHERE = {
  release: retag(unpairedRun(7400000010, inWindow(2)), { workflow_id: 202 }, { workflow: "Release" }),
  pr: [inWindow(12), inWindow(12, 7200)].map((start, i) => retag(unpairedRun(7400000011 + i, start), { ref_kind: "pull_request", event: "pull_request", pr_number: 901 }, { branch: "feature/unpaired" })),
};
// A workflow name and a branch search of 80 characters with no place to break them.
const LONG = `LongNameWithoutBreaks${"x".repeat(59)}`;
const longRun = (id, start, saved, workflowId, workflow, branch) => record({
  id, start, ref: "branch", event: "push", workflowId, branch, workflow,
  totals: { tracked: 1, commands: 4, skipped: 2, ran: 2, command_ms: 20000, lookup_ms: 100, runner_ms: 600000 },
  savings: { post_launch_ms: saved }, price: { share: 1, rate: 2000 },
});
// Two pages whose breakdown changes order: the first puts CI ahead of Release, the second adds so much to Release
// that it leads, so the line for CI moves from the first place to the second while the pages load.
const FLIP = [
  [longRun(7600000001, inWindow(25), 20000, 101, "CI", "main"), longRun(7600000002, inWindow(24), 10000, 202, "Release", "main")],
  [longRun(7600000003, inWindow(10), 60000, 202, "Release", "main"), longRun(7600000004, inWindow(9), 5000, 202, "Release", "main")],
];
const flipPage = (i) => page(FLIP[i].slice().sort(newest), i === 0 ? "f1" : null);
const FIXTURES = {
  history: page(PAGE1, NEXT),
  current: page(CURRENT, null),
  single: page([SINGLE], null),
  private: page(PRIVATE, null, { mode: "private" }),
  empty: page([], null),
  reserved: page(PAGE1.slice(0, 12), null, { repo: RESERVED_REPO }),
  reservedRun: page([PAGE1[3]], null, { repo: RESERVED_REPO }),
  uncompared: page(PAGE1.filter((r) => r.v === 1).slice(0, 8), null),
  tiny: page([TINY], null),
  free: page([{ ...TINY, cost: { ...TINY.cost, usd_micros: 0 } }], null),
  untimed: page(UNTIMED, null),
  paged: chainPage(0),
  privatePaged: page(PRIVATE_CHAIN[0], "p1", { mode: "private" }),
  endless: endlessPage(0),
  // The oldest page was reached.
  windowAll: page(EDGES, null),
  // More is left, but one attempt started before the window, and the report lists newest first: held attempts
  // that reach past the window do not make it shown, since the pages are read one at a time.
  windowOlder: page(EDGES, "w1"),
  // More is left, and the oldest attempt held started inside the window.
  windowRecent: page(EDGES.filter((r) => r !== EDGE.before), "w1"),
  // More is left, and the oldest attempt held started on the window's first second.
  windowEdge: page([EDGE.today, EDGE.onTheEdge].sort(newest), "w1"),
  // Two attempts with a measurement, three without, one before the window and one after it.
  windowMixed: windowPage(MIX.paired, MIX.unpaired, MIX.older, MIX.before, MIX.tomorrow),
  // Two with a measurement, one whose comparison holds nothing paired, and a version 2 record that carries no
  // comparison at all.
  windowBare: windowPage(MIX.paired, MIX.unpaired[0], MIX.bare, MIX.before),
  // No attempt in the window has a command with both timings: three kinds of attempt, none of them measured.
  windowUnmeasured: windowPage(MIX.unpaired, MIX.older, MIX.bare, MIX.before),
  // A measured zero.
  windowZero: windowPage(MIX.zero, MIX.before),
  // A measured zero beside one attempt without timings.
  windowZeroMixed: windowPage(MIX.zero, MIX.unpaired[0], MIX.before),
  // One attempt only, without timings.
  windowOneUnmeasured: windowPage(MIX.unpaired[0]),
  // Attempts only before the window.
  windowOnlyBefore: windowPage(MIX.before),
  // Nothing measured: two attempts whose comparison holds only commands without both timings, three each.
  noneMeasured: windowPage(MIX.unpaired),
  // The same, beside an older record and a version 2 record that carries no comparison.
  noneMeasuredOlder: windowPage(MIX.unpaired, MIX.older, MIX.bare),
  // A measured zero alone, and beside an attempt with no paired command.
  zeroAlone: windowPage(MIX.zero),
  zeroBeside: windowPage(MIX.zero, MIX.unpaired[0]),
  // Nothing counted in the one comparison there is.
  emptyComparison: windowPage(emptyRun(7700000001, inWindow(3))),
  // The breakdown changes order as the second page arrives.
  flip: flipPage(0),
  // Long names in the filters.
  longNames: windowPage(longRun(7500000001, inWindow(4), 12000, 505, LONG, LONG), longRun(7500000002, inWindow(9), 15000, 505, LONG, LONG), longRun(7500000003, inWindow(6), 9000, 101, "CI", "main")),
  // A badge reading beside attempts that carry none, an older record among them, all loaded.
  readingSaved: windowPage(READ, MIX.paired[1], MIX.unpaired, MIX.older),
  // A reading of exactly zero, and one below it.
  readingZero: windowPage(withReading(MIX.paired[0], NOW_S - 120, 0), MIX.paired[1]),
  readingNegative: windowPage(withReading(MIX.paired[0], NOW_S - 120, -300), MIX.paired[1]),
  // Three readings on one page.
  readingNewest: windowPage(READINGS),
  // The first of three pages, its reading ten days old.
  readingPaged: readingPage(0),
  // One attempt that carries a reading, on its own page and in a history of pages that never end.
  readingRun: page([READ], null),
  readingEndless: page([withReading(endlessRow(0), NOW_S - 60, 120000)], "e1"),
  // A breakdown line and a day whose runs measured nothing, beside lines and days that did, a measured zero among them.
  whereMixed: windowPage(MIX.paired, MIX.zero, WHERE.release, WHERE.pr),
};
for (const c of BADGE_CASES) FIXTURES[`badge-${c.name}`] = windowPage(withReading(MIX.paired[0], NOW_S - 60, c.ms), MIX.paired[1]);
for (const ms of Object.keys(READING_EDGES)) FIXTURES[`reading${ms}`] = windowPage(withReading(MIX.paired[0], NOW_S - 60, Number(ms)), MIX.paired[1]);
const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
// Saved counts only measured records, version 2 with Full and Stooped; older records are left out.
const realized = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.savings.realized_ms : 0), 0);
const costMicros = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.cost.usd_micros : 0), 0);
const unpricedMs = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.cost.unpriced_ms : 0), 0);
const fmtN = (n) => new Intl.NumberFormat("en-US").format(n);
const compared = (rows) => rows.filter((r) => r.comparison);
// Measured: a comparison with at least one command that has both timings. A comparison that holds none, as the
// reporter emits when only commands without both timings were counted, measures nothing, and nothing is not zero.
const isMeasured = (r) => Boolean(r.comparison) && r.comparison.matched > 0;
const measured = (rows) => rows.filter(isMeasured);
const sumOf = (rows, key) => compared(rows).reduce((a, r) => a + r.comparison[key], 0);
const msOf = (cdp, selector) => run(cdp, (s) => Number(document.querySelector(s)?.dataset.ms ?? NaN), selector);
const microsOf = (cdp, selector) => run(cdp, (s) => Number(document.querySelector(s)?.dataset.micros ?? NaN), selector);
const unique = (rows) => [...new Map(rows.map((r) => [keyOf(r), r])).values()];
const untimedOf = (rows) => rows.reduce((a, r) => a + r.savings.unknown, 0);
const projectedOf = (rows) => rows.reduce((a, r) => a + r.savings.projected_ms, 0);
// Energy and carbon at the page's two averages, figured here from the fixtures: Saved hours × 5.4 W ÷
// 1,000, then × 460 g CO2e per kWh, to two significant figures after "about". Each figure is held on one
// line by no-break spaces (NB).
const NB = "\u00a0";
const ENERGY_W = 5.4;
const GRID_G = 460;
const sig = (v, n) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: n }).format(v);
const kwhOf = (ms) => ((ms / 3600000) * ENERGY_W) / 1000;
const kwhText = (v) => (v === 0 ? `0${NB}kWh` : v < 0.0001 ? `<0.0001${NB}kWh` : `about${NB}${sig(v, 2)}${NB}kWh`);
const co2Text = (g) => (g === 0 ? `0${NB}g${NB}CO2e` : g < 0.01 ? `<0.01${NB}g${NB}CO2e`
  : Number(g.toPrecision(2)) >= 1000 ? `about${NB}${sig(g / 1000, 2)}${NB}kg${NB}CO2e` : `about${NB}${sig(g, 2)}${NB}g${NB}CO2e`);
const hoursText = (ms) => (ms > 0 && ms < 36000 ? sig(ms / 3600000, 3) : new Intl.NumberFormat("en-US", { maximumFractionDigits: 4 }).format(ms / 3600000));
// The energy statement as drawn: each label with its figure (null when there is none) and how it was made.
const sumsOf = (cdp) => run(cdp, () => Object.fromEntries([...document.querySelectorAll("#sums > div")].map((d) => [
  d.querySelector("dt").textContent, [d.querySelector(".res")?.textContent ?? null, d.querySelector(".how, .none").textContent],
])));

// ---------- the browser
const rendered = goRender(FIXTURES);
if (!rendered && process.env.STOOP_DASHBOARD_REQUIRE_GO === "1") throw new Error("STOOP_DASHBOARD_REQUIRE_GO=1, but no Go toolchain here can build the collector offline");
const pages = rendered ?? Object.fromEntries(Object.entries(FIXTURES).map(([name, h]) => [name, mirror(h)]));
if (process.env.STOOP_DASHBOARD_SHOTS) {
  for (const [name, p] of Object.entries(pages)) writeFileSync(join(process.env.STOOP_DASHBOARD_SHOTS, `${name}.html`), p.html);
}
let chrome;
before(async () => { chrome = await launchChrome(findChrome()); });
after(async () => { await chrome?.close(); });

const run = (cdp, fn, ...args) => cdp.evaluate(`(${fn})(${args.map((a) => JSON.stringify(a)).join(", ")})`);
const settle = (cdp) => cdp.evaluate("document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))");
// Waits inside the page until fn returns true, for a fetch the page answers asynchronously.
const until = (cdp, fn, ...args) => cdp.evaluate(`new Promise((resolve, reject) => { const t0 = performance.now(); const tick = () => { let ok = false; try { ok = (${fn})(${args.map((a) => JSON.stringify(a)).join(", ")}); } catch {} if (ok) resolve(true); else if (performance.now() - t0 > 10000) reject(new Error("condition not met")); else requestAnimationFrame(tick); }; tick(); })`);

// By default a page's request for older history is left pending, so a page with a cursor stays as it was
// drawn: its first page, loading. Tests that want older pages answer them.
const holdOlder = (request) => (/\/data\.json\?before=/.test(request.url) ? undefined : null);
// Installed before the page's own script runs: the clock the page reads, and a count of its history
// requests in flight at once. With hold, those requests wait inside the page until window.__release().
const probe = (iso, hold) => `(() => {
  const Real = Date;
  const shift = Real.parse(${JSON.stringify(iso)}) - Real.now();
  window.Date = class extends Real {
    constructor(...args) { if (args.length) super(...args); else super(Real.now() + shift); }
    static now() { return Real.now() + shift; }
  };
  const flight = { now: 0, most: 0, asked: [] };
  let gate = ${hold ? "new Promise((resolve) => { window.__release = () => { gate = null; resolve(); }; })" : "null"};
  const real = window.fetch.bind(window);
  window.fetch = (...args) => {
    const url = String(args[0]);
    const history = url.includes("/data.json");
    if (history) { flight.now += 1; flight.most = Math.max(flight.most, flight.now); flight.asked.push(url); }
    return Promise.resolve(history ? gate : null).then(() => real(...args)).finally(() => { if (history) flight.now -= 1; });
  };
  window.__flight = flight;
})()`;

async function open({ html, csp }, url = HISTORY, view = DESKTOP, { dark = false, answer = holdOlder, now = NOW, hold = false } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Log.enable");
  const problems = cdp.trackProblems();
  const logged = [];
  cdp.listeners.push((message) => {
    if (message.method === "Log.entryAdded" && ["error", "warning"].includes(message.params.entry.level)) logged.push(message.params.entry.text);
    if (message.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(message.params.type)) logged.push(message.params.args.map((a) => a.value).join(" "));
  });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "window.__violations = []; document.addEventListener('securitypolicyviolation', (e) => window.__violations.push(`${e.violatedDirective} ${e.blockedURI}`));" });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: probe(now, hold) });
  // A fragment never reaches the server, so the page is served for the address without it.
  const served = url.split("#")[0];
  const requests = await cdp.intercept("*", (request) => {
    if (request.url === served && request.method === "GET") {
      return { status: 200, headers: { "content-type": "text/html; charset=utf-8", "content-security-policy": csp, "cache-control": "no-store" }, body: html };
    }
    return answer(request);
  });
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: view.width, height: view.height, deviceScaleFactor: view.scale ?? 1, mobile: view.mobile });
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: dark ? "dark" : "light" }, { name: "prefers-reduced-motion", value: "reduce" }] });
  const loaded = cdp.nextEvent("Page.loadEventFired");
  await cdp.send("Page.navigate", { url });
  await loaded;
  await settle(cdp);
  return { cdp, problems, logged, requests };
}

async function shot(cdp, name) {
  const dir = process.env.STOOP_DASHBOARD_SHOTS;
  if (!dir) return;
  const size = await run(cdp, () => ({ width: document.documentElement.clientWidth, height: document.documentElement.scrollHeight }));
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: size.width, height: size.height, scale: 1 } });
  writeFileSync(join(dir, `${name}.png`), Buffer.from(data, "base64"));
}
// One part of the page, cut from the whole document, for a closer look than the full capture gives.
async function shotOf(cdp, name, selector) {
  const dir = process.env.STOOP_DASHBOARD_SHOTS;
  if (!dir) return;
  const clip = await run(cdp, (s) => {
    const r = document.querySelector(s).getBoundingClientRect();
    return { x: Math.max(0, r.left + scrollX), y: Math.max(0, r.top + scrollY), width: Math.ceil(r.width), height: Math.ceil(r.height), scale: 1 };
  }, selector);
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip });
  writeFileSync(join(dir, `${name}.png`), Buffer.from(data, "base64"));
}

// The page's own exact figure: the title of an element holds "N ms".
const exactOf = (cdp, selector) => run(cdp, (s) => {
  const el = document.querySelector(s);
  return el ? Number(el.title.replace(/[^0-9]/g, "")) : null;
}, selector);
const keysShown = (cdp) => run(cdp, () => [...document.querySelectorAll("#rows tr.run")].map((r) => r.dataset.key));
async function setField(cdp, selector, value) {
  await run(cdp, (s, v) => {
    const el = document.querySelector(s);
    if (el.type === "checkbox") {
      el.checked = v;
      el.dispatchEvent(new Event("change", { bubbles: true }));
    } else {
      el.value = v;
      el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
    }
  }, selector, value);
  await settle(cdp);
}
async function press(cdp, selector) {
  const point = await run(cdp, (s) => {
    const el = document.querySelector(s);
    if (!el) throw new Error(`nothing matches ${s}`);
    el.scrollIntoView({ block: "center", inline: "center" });
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    const top = document.elementFromPoint(x, y);
    return { x, y, hit: top === el || el.contains(top) || top?.closest("g") === el };
  }, selector);
  assert.ok(point.hit, `${selector} is covered at its centre`);
  for (const type of ["mousePressed", "mouseReleased"]) {
    await cdp.send("Input.dispatchMouseEvent", { type, x: point.x, y: point.y, button: "left", clickCount: 1 });
  }
  await settle(cdp);
}
// Elements that leave the viewport sideways, outside the boxes that scroll on purpose: data tables,
// and the section strip, which scrolls sideways on narrow screens. Each is the outermost element
// that leaves, with its width and text, so a failure names what to fix.
const overflow = (cdp) => run(cdp, () => {
  const vw = document.documentElement.clientWidth;
  const leaves = (el) => {
    const r = el.getBoundingClientRect();
    return (r.width > 0 || r.height > 0) && (r.right > vw + 0.5 || r.left < -0.5);
  };
  const out = [];
  for (const el of document.querySelectorAll("body *")) {
    if (el.closest(".scroll, svg, .skip, thead, script, style, noscript, #section-links") || !leaves(el)) continue;
    if (el.parentElement !== document.body && leaves(el.parentElement)) continue;
    const r = el.getBoundingClientRect();
    out.push(`${el.tagName.toLowerCase()}#${el.id}.${String(el.className).split(" ")[0]} ${Math.round(r.left)}..${Math.round(r.right)} (${Math.round(r.width)} wide) "${el.textContent.trim().slice(0, 30)}"`);
  }
  return { vw, page: document.documentElement.scrollWidth, out: out.slice(0, 8) };
});
// The faces a Linux runner falls back to are wider than the ones the page names. These swap in
// faces wider still, on any machine that has them, through the page's own custom properties.
async function wideFaces(cdp) {
  await run(cdp, () => {
    const root = document.documentElement.style;
    root.setProperty("--text", 'Verdana, "DejaVu Sans", sans-serif');
    root.setProperty("--mono", '"Courier New", "DejaVu Sans Mono", monospace');
    root.setProperty("--display", 'Verdana, "DejaVu Serif", serif');
  });
  await settle(cdp);
  await settle(cdp);
}
async function clean(cdp, problems, logged, requests, allowed = []) {
  assert.deepEqual(problems, [], "the page threw");
  assert.deepEqual(await run(cdp, () => window.__violations), [], "the page broke its own policy");
  assert.deepEqual(logged.filter((l) => /Content Security Policy|Refused|Trusted Type/i.test(l)), []);
  // A page whose data island holds a cursor asks its own address for older pages, and for nothing else.
  const cursor = await run(cdp, () => JSON.parse(document.getElementById("stoop-data")?.textContent ?? "null")?.next ?? null);
  const own = cursor === null ? [] : [`${requests[0].url}/data.json?before=`];
  const outside = requests.filter((r) => ![...allowed, ...own].some((a) => r.url.startsWith(a)) && r.url !== requests[0].url);
  assert.deepEqual(outside.map((r) => r.url), [], "the page asked for something it should not");
}
// ---------- what the loading did, read back from the page
const quiet = (ms = 400) => new Promise((resolve) => setTimeout(resolve, ms));
const flightOf = (cdp) => run(cdp, () => JSON.parse(JSON.stringify(window.__flight)));
const scopeOf = (cdp) => run(cdp, () => document.getElementById("scope").textContent);
// The statement of what the totals cover, as every block of totals repeats it: [the block, its words].
const coversOf = (cdp) => run(cdp, () => [...document.querySelectorAll(".covers")].map((p) => [p.parentElement.id, p.textContent]));
const coverageOf = (cdp) => run(cdp, () => document.getElementById("coverage").textContent);
const buttonsOf = (cdp) => run(cdp, () => [...document.querySelectorAll("#coverage button")].map((b) => b.textContent));
// What the page says once the last page is in: how far back it loaded, and that it cannot promise more. The
// history cursor reads each page on its own, so an attempt published while the pages load can be in none of them.
const OLDEST = "Coverage: loaded to the oldest page; attempts published since this page opened may not be included.";
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const oldestReached = (cdp) => until(cdp, () => /Coverage: loaded to the oldest page/.test(document.getElementById("scope").textContent));
// The controls' own line under the overview, once everything is loaded.
const BACK_TO_OLDEST = "All pages are loaded, back to the oldest (reports keep 90 days). Attempts published since this page opened may not be included.";
// Text that leaves its box (a headline cut off by the band, a statement past the screen), measured as the
// text's own extent against its element and the viewport, for the elements that name the filters.
const spill = (cdp, selector) => run(cdp, (s) => [...document.querySelectorAll(s)].filter((el) => el.getClientRects().length).map((el) => {
  const box = el.getBoundingClientRect();
  const range = document.createRange();
  range.selectNodeContents(el);
  const text = range.getBoundingClientRect();
  return { what: el.id || `${el.tagName.toLowerCase()}.${el.className}`, textRight: Math.round(text.right), boxRight: Math.round(box.right), screen: document.documentElement.clientWidth, over: el.scrollWidth - el.clientWidth };
}).filter((m) => m.textRight > m.boxRight + 0.5 || m.textRight > m.screen + 0.5 || m.over > 1), selector);
const windowLines = (cdp) => run(cdp, () => [...document.querySelectorAll("#window p")].map((p) => p.textContent));
// The headline as a reader reads it: its state, the figure and what stands beside it, the pairing line, the
// meter and bars, and the cost with its qualifier.
const headlineOf = (cdp) => run(cdp, () => {
  const saved = document.getElementById("saved");
  return {
    state: document.getElementById("compare").dataset.state, saved: saved.textContent, word: saved.classList.contains("word"), ms: saved.dataset.ms,
    note: document.getElementById("saved-note").textContent, cover: document.getElementById("cmp-cover").textContent,
    meter: !document.getElementById("cmp-meter").hidden, bars: document.querySelectorAll("#compare .pair").length,
    cost: document.getElementById("cost").textContent, costNote: document.getElementById("cost-note").textContent,
  };
});
// The breakdown's lines as drawn: each label with its figure and its reason.
const tallyLines = (cdp) => run(cdp, () => Object.fromEntries([...document.querySelectorAll("#tally > div")].map((d) => [
  d.querySelector("dt").textContent, [d.querySelector(".amt").textContent, d.querySelector(".why").textContent],
])));
// An opened run's blocks as drawn (in the list, or on the run's own page): each title with its lines.
const factsOf = (cdp) => run(cdp, () => Object.fromEntries([...document.querySelectorAll("tr.detail .facts section, #attempt-summary .facts section")].map((s) => [
  s.querySelector("h4").textContent, [...s.querySelectorAll("dl > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector("dd").textContent]),
])));
// One run's row as drawn: its pair, its price, its Saved (and whether that is a figure), and its untimed note.
const rowOf = (cdp, key) => run(cdp, (k) => {
  const tr = document.querySelector(`#rows tr.run[data-key="${k}"]`);
  return {
    pair: tr.querySelector(".c-cmp").textContent, cost: tr.querySelector(".c-cost").textContent, saved: tr.querySelector(".c-saved .num, .c-saved .na").textContent,
    figure: Boolean(tr.querySelector(".c-saved .num")), note: tr.querySelector(".gapnote")?.textContent ?? null,
  };
}, key);
// Everything a reader can read: the page's text, and its titles, labels and alternative text. With a selector,
// everything outside what it matches.
const wordsOf = (cdp, outside = null) => run(cdp, (s) => {
  const keep = (node) => s === null || !node.parentElement?.closest(s) && !node.closest?.(s);
  const out = [document.title];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walk.nextNode(); n; n = walk.nextNode()) if (!n.parentElement.closest("script, style") && keep(n)) out.push(n.nodeValue);
  for (const el of document.querySelectorAll("[title], [aria-label], [alt]")) if (keep(el)) out.push(el.getAttribute("title") ?? "", el.getAttribute("aria-label") ?? "", el.getAttribute("alt") ?? "");
  return out.join(" ");
}, outside);
// A breakdown's lines as drawn: the name, then each cell's words.
const splitOf = (cdp, id) => run(cdp, (i) => [...document.querySelectorAll(`#${i} tbody tr`)].map((tr) => [tr.querySelector("th").textContent, ...[...tr.querySelectorAll("td")].map((td) => td.textContent)]), id);
// The daily figures as drawn: each day with its attempts, its Saved and its Saved to date.
const daysOf = (cdp) => run(cdp, () => [...document.querySelectorAll("#table-days tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent)));
// The daily chart as drawn: its Saved areas and shadow line as lists of [x, y], the zero line, the span a reader points
// into, the note shown instead of a chart, the resting readout and the chart's label.
const dayChart = (cdp) => run(cdp, () => {
  const svg = document.querySelector("#plot-days svg");
  const vertices = (shape) => shape.getAttribute("points").trim().split(/\s+/).map((p) => p.split(",").map(Number));
  const hit = svg?.querySelector("rect.hit");
  return {
    saved: Object.fromEntries([...document.querySelectorAll("#plot-days polygon")].map((p) => [p.getAttribute("class"), vertices(p)])),
    shadow: [...document.querySelectorAll("#plot-days polyline.l-shadow")].map(vertices),
    base: svg ? Number(svg.querySelector("line.base").getAttribute("y1")) : null,
    hit: hit ? { x: Number(hit.getAttribute("x")), width: Number(hit.getAttribute("width")) } : null,
    note: document.querySelector("#plot-days .empty-plot")?.textContent ?? null,
    readout: document.getElementById("readout-days").textContent,
    role: svg?.getAttribute("role") ?? null,
    label: svg?.getAttribute("aria-label") ?? null,
  };
});
const utcDay = (secs) => Math.floor(secs / 86400);
// The first and last UTC days the daily chart spans for these attempts: the days they started on.
const dayRange = (rows) => [Math.min(...rows.map((r) => utcDay(r.run.started_at))), Math.max(...rows.map((r) => utcDay(r.run.started_at)))];
// Where the start of a UTC day sits along the chart, in the chart's own units.
const dayX = (chart, rows, day) => {
  const [lo, hi] = dayRange(rows);
  return chart.hit.x + ((day - lo) / (hi + 1 - lo)) * chart.hit.width;
};
// Points at the middle of a UTC day in the daily chart, as a reader's pointer does, and reads what the chart shows.
async function hoverDay(cdp, rows, day) {
  const [lo, hi] = dayRange(rows);
  const at = await run(cdp, (share) => {
    const hit = document.querySelector("#plot-days rect.hit");
    hit.scrollIntoView({ block: "center" });
    const r = hit.getBoundingClientRect();
    return { x: r.left + r.width * share, y: r.top + r.height / 2 };
  }, (day - lo + 0.5) / (hi + 1 - lo));
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: at.x, y: at.y });
  await settle(cdp);
  return run(cdp, () => {
    const guide = document.querySelector("#plot-days line.guide");
    const dot = document.querySelector("#plot-days circle.dot");
    return {
      readout: document.getElementById("readout-days").textContent, guide: guide.getAttribute("visibility"), guideX: Number(guide.getAttribute("x1")),
      dot: dot.getAttribute("visibility"), cx: Number(dot.getAttribute("cx")), cy: Number(dot.getAttribute("cy")),
    };
  });
}
// Moves the pointer off the daily chart, to the page's left edge level with it.
async function leaveChart(cdp) {
  const y = await run(cdp, () => {
    const r = document.querySelector("#plot-days rect.hit").getBoundingClientRect();
    return r.top + r.height / 2;
  });
  await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 1, y });
  await settle(cdp);
}
// The y of a series at an x it has a vertex for, within the rounding the chart draws with.
const yAt = (vertices, x) => vertices.find(([vx]) => Math.abs(vx - x) <= 0.051)?.[1] ?? null;
// The README badge reading as drawn, line by line.
const readingLines = (cdp) => run(cdp, () => [...document.querySelectorAll("#reading p")].map((p) => p.textContent));
// What the reading says of itself, after its figure: Stoop's overhead, the whole repository, and which reading it is.
const READING_SCOPE = "Net: Stoop's own overhead is taken off, and the badge covers the whole repository, so the filters do not apply. This is the newest reading in the loaded run attempts.";
const NET = /\bnet\b/i;
const json = (body) => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const plain = (status, body) => ({ status, headers: { "content-type": "text/plain" }, body });
const PATH = `/${REPO}`;

test("the Go presenter and the mirror this test falls back on make the same page", { skip: pages.history.by !== "go" && "no Go toolchain here can build the collector offline" }, () => {
  for (const [name, history] of Object.entries(FIXTURES)) {
    const ours = mirror(history);
    const theirs = pages[name];
    const island = /<script type="application\/json" id="stoop-data">(.*?)<\/script>/s;
    assert.equal(theirs.html.replace(island, "<ISLAND>"), ours.html.replace(island, "<ISLAND>"), `${name}: pages differ outside the data`);
    assert.deepEqual(JSON.parse(theirs.html.match(island)[1]), history, `${name}: the data island differs`);
    assert.equal(theirs.csp, ours.csp, `${name}: the policies differ`);
    assert.equal(theirs.headers["cache-control"], "no-store");
    assert.equal(theirs.headers["referrer-policy"], "no-referrer");
  }
});

test("the history page draws its totals under its own policy, asking only for its own older pages", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  await clean(cdp, problems, logged, requests);
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(PAGE1));
  assert.deepEqual(await keysShown(cdp), PAGE1.map(keyOf));
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .slot").length), 84);
  const days = new Set(PAGE1.map((r) => Math.floor(r.run.started_at / 86400))).size;
  assert.equal(await run(cdp, () => document.querySelectorAll("#table-days tbody tr").length), days);
  const scope = await run(cdp, () => document.getElementById("scope").textContent);
  assert.match(scope, /^84 run attempts started from .+ to .+ 2026 \(UTC\)\./);
  const untimed = untimedOf(PAGE1);
  assert.ok(untimed > 1 && scope.endsWith(` ${untimed} commands without both timings are left out of the totals; the rest of each run still counts.`), scope);
  // The estimated cost is the sum of the published costs; version 1 records count as not priced.
  assert.ok(PAGE1.some((r) => r.v === 1) && costMicros(PAGE1) > 0);
  assert.equal(await microsOf(cdp, "#cost"), costMicros(PAGE1));
  assert.equal(await microsOf(cdp, ".tally [data-metric='cost-usd-micros']"), costMicros(PAGE1));
  assert.equal(await exactOf(cdp, ".tally [data-metric='unpriced-ms']"), unpricedMs(PAGE1));
  assert.match(await run(cdp, () => document.getElementById("cost").textContent), /^\$[0-9,]+\.[0-9]{2,4}$/);
  assert.match(await run(cdp, () => document.getElementById("cost-note").textContent), /^for [0-9]+% of Saved; the rest is not priced$/);
  // Needs attention: evidence gaps, or saved time with no rate at all; partly priced runs are routine.
  const flagged = PAGE1.filter((r) => r.savings.unknown + r.savings.unverified + r.savings.conflicts + r.totals.partial + r.totals.unavailable + r.totals.pending > 0 ||
    (r.comparison && r.savings.realized_ms > 0 && r.cost.priced_ms === 0));
  assert.equal(await run(cdp, () => document.getElementById("attention").textContent), String(flagged.length));
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#attention-list a")].map((a) => a.getAttribute("href"))), ["#ledger?gaps=1", "#ledger?unpriced=1"]);
  // No run here goes wholly unpriced, so the note names only the gaps; partly priced time is listed apart.
  assert.equal(PAGE1.filter((r) => r.comparison && r.savings.realized_ms > 0 && r.cost.priced_ms === 0).length, 0);
  assert.equal(await run(cdp, () => document.getElementById("attention-note").textContent), "of 84 runs: evidence gaps");
  // Without Stoop and with Stoop: the summed pairs of every record that carries them, on one scale.
  assert.ok(compared(PAGE1).length && compared(PAGE1).length < PAGE1.length);
  assert.equal(await msOf(cdp, "#cmp-full"), sumOf(PAGE1, "without_ms"));
  assert.equal(await msOf(cdp, "#cmp-stooped"), sumOf(PAGE1, "with_ms"));
  // Saved is exactly Full minus Stooped, the one time figure in the headline.
  assert.equal(await msOf(cdp, "#saved"), sumOf(PAGE1, "without_ms") - sumOf(PAGE1, "with_ms"));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#compare .pl")].map((l) => l.textContent)), ["Full", "Stooped"]);
  const widths = await run(cdp, () => [...document.querySelectorAll("#compare .pf")].map((f) => Math.round(f.getBoundingClientRect().width)));
  assert.ok(widths[0] > widths[1] && widths[1] > 0, `common scale: ${widths}`);
  assert.equal(await run(cdp, () => document.getElementById("cmp-cover").textContent),
    `${fmtN(sumOf(PAGE1, "matched"))} of ${fmtN(sumOf(PAGE1, "matched") + sumOf(PAGE1, "unmatched"))} commands paired; ${PAGE1.length - compared(PAGE1).length} older runs left out`);
  assert.match(await run(cdp, () => document.getElementById("cmp-pct").textContent), /^[0-9<>]+% of Full$/);
  assert.equal(await exactOf(cdp, ".tally [data-metric='full-ms']"), sumOf(PAGE1, "without_ms"));
  assert.equal(await exactOf(cdp, ".tally [data-metric='stooped-ms']"), sumOf(PAGE1, "with_ms"));
  assert.equal(await exactOf(cdp, ".tally [data-metric='saved-ms']"), realized(PAGE1));
  // No second time figure competes with Saved, and none of the older labels remain.
  assert.equal(await run(cdp, () => document.querySelectorAll("#tiles .big").length), 2);
  assert.doesNotMatch(await run(cdp, () => document.getElementById("main").innerText), /without stoop|with stoop|time avoided/i);
  // The words "before" and "after" no longer name what Stoop did.
  assert.doesNotMatch(await run(cdp, () => document.getElementById("main").innerText), /\b(before|after) jobs\b/i);
  // Every outside link is GitHub's, for this repository, or the stoop site; every other link stays on
  // this repository's canonical path or in this page.
  const hrefs = await run(cdp, () => [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href")));
  for (const href of hrefs) assert.ok(href.startsWith(`https://github.com/${REPO}/`) || href.startsWith("https://stoop.build/") || href === `https://github.com/${REPO}` || href.startsWith("#") || href === `/${REPO}` || href.startsWith(`/${REPO}/`), href);
  assert.equal(hrefs.filter((h) => h.startsWith("/github/")).length, 0, "no link takes the prefixed form for an owner that does not need it");
  // Labels arrive as text, never markup.
  assert.equal(await run(cdp, () => window.__pwned), undefined);
  assert.equal(await run(cdp, () => document.querySelectorAll("img").length), 1);
  assert.ok(await run(cdp, (h) => [...document.querySelectorAll("#rows .lab")].some((e) => e.textContent.includes(h)), HOSTILE));
  assert.equal(await run(cdp, () => document.getElementById("signout").hidden), true, "a public page offers no sign-out");
  await shot(cdp, "history-desktop");
});

test("filters change the figure, the statement, the charts and the ledger together", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  const expect = async (rows, label) => {
    assert.equal(await exactOf(cdp, "#saved"), realized(rows), `${label}: figure`);
    assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(rows), `${label}: statement`);
    assert.deepEqual((await keysShown(cdp)).sort(), rows.map(keyOf).sort(), `${label}: ledger`);
    assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .slot").length), rows.length, `${label}: chart`);
  };
  await setField(cdp, "#f-source", "pull_request");
  const prs = PAGE1.filter((r) => r.run.ref_kind === "pull_request");
  await expect(prs, "pull requests");
  assert.match(await run(cdp, () => document.getElementById("scope").textContent), new RegExp(`^${prs.length} of 84 loaded run attempts match the filters`));
  assert.equal(await microsOf(cdp, "#cost"), costMicros(prs), "pull requests: cost");
  await setField(cdp, "#f-source", "merge_queue");
  await expect(PAGE1.filter((r) => r.run.ref_kind === "merge_queue"), "merge queue");
  await setField(cdp, "#f-source", "all");
  await setField(cdp, "#f-workflow", "202");
  await expect(PAGE1.filter((r) => r.run.workflow_id === 202), "workflow");
  await setField(cdp, "#f-workflow", "all");
  const pr = PAGE1.find((r) => r.run.pr_number !== null).run.pr_number;
  await setField(cdp, "#f-query", `#${pr}`);
  await expect(PAGE1.filter((r) => r.run.pr_number === pr), "one pull request");
  await setField(cdp, "#f-query", "main");
  await expect(PAGE1.filter((r) => r.branch !== null && r.branch.toLowerCase().includes("main")), "branch text");
  await setField(cdp, "#f-query", PAGE1[5].run.head_sha.slice(0, 8));
  await expect([PAGE1[5]], "commit prefix");
  await setField(cdp, "#f-query", "");
  await setField(cdp, "#f-gaps", true);
  const gappy = PAGE1.filter((r) => r.savings.unknown + r.savings.unverified + r.savings.conflicts + r.totals.partial + r.totals.unavailable + r.totals.pending > 0);
  await expect(gappy, "evidence gaps");
  await setField(cdp, "#f-gaps", false);
  await setField(cdp, "#f-unpriced", true);
  const loose = PAGE1.filter((r) => r.comparison && r.cost.unpriced_ms > 0);
  await expect(loose, "time not priced");
  assert.equal(await run(cdp, () => location.hash), "#overview?unpriced=1");
  await press(cdp, "#f-clear");
  await expect(PAGE1, "cleared");
  await setField(cdp, "#f-query", "no-such-branch");
  assert.equal(await run(cdp, () => document.getElementById("empty").hidden), false);
  assert.equal(await exactOf(cdp, "#saved"), 0);
  await clean(cdp, problems, logged, requests);
});

test("the strip reaches every section and marks the one in view", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#section-links a")].map((a) => [a.textContent, a.getAttribute("href")])), [
    ["Overview", "#overview"], ["Where", "#where"], ["Over time", "#trend"], ["Runs", "#ledger"], ["Energy", "#worth"], ["How it's counted", "#method"],
  ]);
  assert.equal(await run(cdp, () => document.getElementById("back").hidden), true, "the history page has no way back to itself");
  assert.equal(await run(cdp, () => document.getElementById("crumb-repo").getAttribute("aria-current")), "page");
  for (const [id, label] of [["ledger", "Runs"], ["where", "Where"], ["trend", "Over time"]]) {
    await press(cdp, `#section-links a[href='#${id}']`);
    await until(cdp, (s) => location.hash === `#${s}`, id);
    await until(cdp, (l) => document.querySelector("#section-links a[aria-current='true']")?.textContent === l, label);
    const placed = await run(cdp, (s) => {
      const strip = document.getElementById("sections").getBoundingClientRect();
      const h2 = document.querySelector(`#${s} h2`).getBoundingClientRect();
      return { strip: Math.round(strip.top), below: h2.top >= strip.bottom - 1, hit: document.elementFromPoint(h2.left + 4, h2.top + h2.height / 2)?.closest("h2")?.parentElement?.id ?? null };
    }, id);
    assert.equal(placed.strip, 0, `${id}: the strip stays at the top`);
    assert.ok(placed.below && placed.hit === id, `${id}: the heading sits under the strip, uncovered: ${JSON.stringify(placed)}`);
  }
  await clean(cdp, problems, logged, requests);
});

test("a breakdown line opens only its runs, and Back undoes it", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  const queue = PAGE1.filter((r) => r.run.ref_kind === "merge_queue");
  const lineOf = (sel, text) => run(cdp, (s, t) => {
    const a = [...document.querySelectorAll(`${s} a.drill`)].find((x) => x.textContent === t);
    const tr = a.closest("tr");
    return { href: a.getAttribute("href"), runs: tr.children[1].textContent, ms: Number(tr.querySelector("td:last-child .num").title.replace(/[^0-9]/g, "")) };
  }, sel, text);
  // Every source line adds up from the rows, and the lines together make the total.
  let total = 0;
  for (const [kind, label] of [["pull_request", "Pull requests"], ["merge_queue", "Merge queue"], ["branch", "Branches"], ["tag", "Tags"], ["other", "Other"]]) {
    const rows = PAGE1.filter((r) => r.run.ref_kind === kind);
    if (!rows.length) continue;
    const line = await lineOf("#by-source", label);
    assert.deepEqual(line, { href: `#ledger?source=${kind}`, runs: String(rows.length), ms: realized(rows) }, label);
    total += line.ms;
  }
  assert.equal(total, realized(PAGE1));
  await press(cdp, "#by-source a[href='#ledger?source=merge_queue']");
  await until(cdp, () => document.getElementById("f-source").value === "merge_queue");
  assert.deepEqual((await keysShown(cdp)).sort(), queue.map(keyOf).sort());
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(queue));
  assert.equal(await run(cdp, () => location.hash), "#ledger?source=merge_queue");
  assert.equal(await run(cdp, () => document.querySelector("#filtered p").textContent), `Filtered: Merge queue. ${queue.length} of 84 loaded run attempts.`);
  // A workflow line from here keeps the source already held.
  const wf = queue[0].run.workflow_id;
  const both = queue.filter((r) => r.run.workflow_id === wf);
  await press(cdp, `#by-workflow a[href='#ledger?source=merge_queue&workflow=${wf}']`);
  await until(cdp, (w) => document.getElementById("f-workflow").value === w, String(wf));
  assert.deepEqual((await keysShown(cdp)).sort(), both.map(keyOf).sort());
  // Back undoes one step at a time, and Forward takes it again.
  await run(cdp, () => history.back());
  await until(cdp, () => document.getElementById("f-workflow").value === "all" && document.getElementById("f-source").value === "merge_queue");
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  await run(cdp, () => history.back());
  await until(cdp, () => document.getElementById("f-source").value === "all");
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.equal(await run(cdp, () => document.getElementById("filtered").hidden), true);
  await run(cdp, () => history.forward());
  await until(cdp, () => document.getElementById("f-source").value === "merge_queue");
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  // The strip's own button clears every filter and keeps the reader where they are.
  await press(cdp, "#filtered button");
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.equal(await run(cdp, () => location.hash), "#ledger");
  assert.deepEqual(await keysShown(cdp), PAGE1.map(keyOf));
  await clean(cdp, problems, logged, requests);
});

test("pull requests carry their merge queue runs into one line", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  const byPr = new Map();
  for (const r of PAGE1) {
    if (r.run.pr_number === null) continue;
    byPr.set(r.run.pr_number, [...(byPr.get(r.run.pr_number) ?? []), r]);
  }
  const lines = await run(cdp, () => [...document.querySelectorAll("#by-pr tbody tr")].map((tr) => ({
    pr: tr.querySelector("a.drill").textContent, href: tr.querySelector("a.drill").getAttribute("href"), gh: tr.querySelector("a.ext").getAttribute("href"),
    runs: tr.children[1].textContent, ms: Number(tr.querySelector("td:last-child .num").title.replace(/[^0-9]/g, "")), sub: tr.querySelector("th .sub").textContent,
  })));
  assert.equal(lines.length, Math.min(8, byPr.size));
  for (const l of lines) {
    const n = Number(l.pr.slice(1));
    const rows = byPr.get(n);
    assert.equal(l.runs, String(rows.length), l.pr);
    assert.equal(l.ms, realized(rows), l.pr);
    assert.equal(l.href, `#ledger?q=%23${n}`);
    assert.equal(l.gh, `https://github.com/${REPO}/pull/${n}`);
    const queued = rows.filter((r) => r.run.ref_kind === "merge_queue").length;
    assert.match(l.sub, queued ? new RegExp(`, ${queued} merge queue runs?$`) : /^\d+ pull request runs?$/, l.pr);
  }
  assert.deepEqual(lines.map((l) => l.ms), lines.map((l) => l.ms).slice().sort((a, b) => b - a), "most time avoided first");
  assert.match(await run(cdp, () => document.querySelector("#by-pr .more-note")?.textContent ?? ""), byPr.size > 8 ? new RegExp(`^${byPr.size - 8} more in view`) : /^$/);
  // The opened run names the rest of its pull request, queue runs included.
  const pick = [...byPr.values()].find((rows) => rows.length > 1 && rows.some((r) => r.run.ref_kind === "merge_queue"));
  assert.ok(pick, "the fixtures hold a pull request with a merge queue run");
  await press(cdp, `#rows tr.run[data-key="${keyOf(pick[0])}"] .toggle`);
  const related = await run(cdp, () => document.querySelector("tr.detail .related").textContent);
  assert.match(related, new RegExp(`Pull request #${pick[0].run.pr_number} has ${pick.length} run attempts loaded, \\d+ of them in the merge queue`));
  // Its Saved covers only the attempts measured, and says so when that is not all of them.
  const counted = measured(pick).length;
  assert.match(related, !counted ? /, none of them measured\. / : counted < pick.length ? new RegExp(` saved between the ${counted} measured\\. `) : / saved between them\. /);
  await press(cdp, "tr.detail .related a.drill");
  await until(cdp, (n) => document.getElementById("f-query").value === `#${n}`, pick[0].run.pr_number);
  assert.deepEqual((await keysShown(cdp)).sort(), pick.map(keyOf).sort());
  await clean(cdp, problems, logged, requests);
  await run(cdp, () => window.scrollTo(0, document.getElementById("where").offsetTop));
});

test("an address with filters in its fragment opens filtered, at its section", async () => {
  const want = PAGE1.filter((r) => r.run.ref_kind === "pull_request" && r.savings.unknown + r.savings.unverified + r.savings.conflicts + r.totals.partial + r.totals.unavailable + r.totals.pending > 0);
  const { cdp, problems, logged, requests } = await open(pages.history, `${HISTORY}#ledger?source=pull_request&gaps=1`);
  assert.deepEqual(await run(cdp, () => [document.getElementById("f-source").value, document.getElementById("f-gaps").checked]), ["pull_request", true]);
  assert.deepEqual((await keysShown(cdp)).sort(), want.map(keyOf).sort());
  assert.equal(await exactOf(cdp, "#saved"), realized(want));
  // The section stops just below the strip, which now names the filters, with its heading uncovered.
  await until(cdp, () => {
    const gap = document.querySelector("#ledger h2").getBoundingClientRect().top - document.getElementById("sections").getBoundingClientRect().bottom;
    return gap >= 0 && gap < 90;
  });
  // Values outside the closed lists are dropped, never shown or matched.
  const odd = await open(pages.history, `${HISTORY}#ledger?source=%3Cb%3E&workflow=abc`);
  assert.deepEqual(await run(odd.cdp, () => [document.getElementById("f-source").value, document.getElementById("f-workflow").value]), ["all", "all"]);
  assert.equal(await exactOf(odd.cdp, "#saved"), realized(PAGE1));
  await clean(cdp, problems, logged, requests);
});

test("an owner named like the service's own paths keeps the /github prefix in every link", async () => {
  const { cdp, problems, logged, requests } = await open(pages.reserved, RESERVED);
  await clean(cdp, problems, logged, requests);
  const own = await run(cdp, () => [...document.querySelectorAll("a[href^='/']")].map((a) => a.getAttribute("href")));
  assert.ok(own.length > 12, own.join(" "));
  for (const href of own) assert.ok(href === `/github/${RESERVED_REPO}` || href.startsWith(`/github/${RESERVED_REPO}/`), href);
  const r = PAGE1[3];
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-run > a`).getAttribute("href"), keyOf(r)), `/github/${RESERVED_REPO}/runs/${r.run.id}/attempts/${r.run.attempt}`);
  assert.ok(pages.reserved.html.includes(`<a href="/github/${RESERVED_REPO}/data.json">JSON</a>`), "the no-script link names the same path");
  const page = await open(pages.reservedRun, `${RESERVED}/runs/${r.run.id}/attempts/${r.run.attempt}`);
  assert.equal(await run(page.cdp, () => document.getElementById("back").getAttribute("href")), `/github/${RESERVED_REPO}`);
  assert.equal(await run(page.cdp, () => document.getElementById("attempt").hidden), false);
  assert.equal(await exactOf(page.cdp, "#saved"), r.savings.realized_ms);
  await clean(page.cdp, page.problems, page.logged, page.requests);
});

test("older pages load by themselves through data.json, and each attempt counts once", async () => {
  const asked = [];
  const answer = (request) => {
    asked.push(request);
    if (request.url === `${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`) return json(page(PAGE2, null));
    return null;
  };
  const { cdp, problems, logged, requests } = await open(pages.history, HISTORY, DESKTOP, { answer });
  await until(cdp, () => document.querySelectorAll("#rows tr.run").length === 124);
  const everything = unique([...PAGE1, ...PAGE2]);
  assert.equal(everything.length, 124);
  assert.equal(await exactOf(cdp, "#saved"), realized(everything));
  // Energy and carbon follow every page loaded.
  const s = await sumsOf(cdp);
  assert.ok(realized(everything) !== realized(PAGE1));
  assert.deepEqual([s.Energy[0], s.Carbon[0]], [kwhText(kwhOf(realized(everything))), co2Text(kwhOf(realized(everything)) * GRID_G)]);
  assert.equal(await run(cdp, () => document.querySelector("#coverage button")), null, "no more pages to load");
  assert.equal(await coverageOf(cdp), `124 run attempts loaded, newest first. ${BACK_TO_OLDEST} Newest page as JSON`);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].method, "GET");
  // The older rows' missing workflow names fall back to the name the newer rows carry.
  const nightly = await run(cdp, () => [...document.querySelectorAll("#f-workflow option")].map((o) => o.textContent));
  assert.ok(nightly.includes("Nightly checks"), nightly.join(" | "));
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

test("every older page loads on its own, one request at a time, and the headline says how far back it loaded, with the exact count", async () => {
  const asked = [];
  const answer = (request) => {
    const i = chainIndex(request.url);
    if (i < 1) return null;
    asked.push(i);
    return json(chainPage(i));
  };
  // The first older request waits inside the page, so the headline can be read while loading is under way.
  const { cdp, problems, logged, requests } = await open(pages.paged, HISTORY, DESKTOP, { answer, hold: true });
  await quiet();
  assert.deepEqual(await flightOf(cdp), { now: 1, most: 1, asked: [`${PATH}/data.json?before=p1`] }, "one request, and no second while it is in flight");
  assert.match(await scopeOf(cdp), /^20 run attempts started from .+ \(UTC\)\. No filters: all branches and workflows\. Coverage: partial: older attempts not loaded\. Gross: /);
  assert.deepEqual(await buttonsOf(cdp), ["Loading older runs…"]);
  assert.equal(await run(cdp, () => document.querySelector("#coverage button").disabled), true);
  assert.equal(await exactOf(cdp, "#saved"), realized(CHAIN[0]));
  assert.equal(await run(cdp, () => document.getElementById("saved-note").textContent), "Saved, gross");
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await shot(cdp, "history-loading");
  await run(cdp, () => window.__release());
  await oldestReached(cdp);
  await quiet();
  assert.deepEqual(asked, [1, 2, 3, 4, 5, 6], "each older page once, in order");
  assert.deepEqual(await flightOf(cdp), { now: 0, most: 1, asked: [1, 2, 3, 4, 5, 6].map((i) => `${PATH}/data.json?before=p${i}`) }, "never two requests at once");
  assert.match(await scopeOf(cdp), new RegExp(`^124 run attempts started from .+ to .+ 2026 \\(UTC\\)\\. No filters: all branches and workflows\\. ${escapeRe(OLDEST)} Gross: Stoop's own checking, restoring and replay time is not taken off\\.`));
  // Every block of totals carries the same statement of what it covers, and the headline says it first.
  const covers = await coversOf(cdp);
  assert.deepEqual(covers.map(([block]) => block), ["statement", "where", "trend", "worth"]);
  assert.ok(covers.every(([, words]) => words === covers[0][1]), JSON.stringify(covers));
  assert.match(covers[0][1], new RegExp(`^124 run attempts started from .+ to .+ 2026 \\(UTC\\)\\. No filters: all branches and workflows\\. ${escapeRe(OLDEST)}$`));
  assert.ok((await scopeOf(cdp)).startsWith(covers[0][1]));
  // Nothing says complete, and nothing says every attempt: only how far back it loaded, and what that cannot promise.
  assert.doesNotMatch(await wordsOf(cdp), /every attempt the report keeps|Coverage: complete|complete, every/i);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL), "the headline totals the attempts loaded to the oldest page");
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(ALL));
  assert.deepEqual((await keysShown(cdp)).sort(), ALL.map(keyOf).sort());
  assert.equal(await run(cdp, () => document.querySelectorAll("#coverage button").length), 0, "nothing is left to load");
  assert.equal(await coverageOf(cdp), `124 run attempts loaded, newest first. ${BACK_TO_OLDEST} Newest page as JSON`);
  // The oldest page was reached, so the last 30 UTC days show: the attempts that started on those dates, counted
  // only where a command has both timings, with how many that is and how many were left out.
  const inside = ALL.filter((r) => Math.floor(r.run.started_at / 86400) >= FIRST && Math.floor(r.run.started_at / 86400) <= TODAY);
  const paired = inside.filter((r) => r.comparison && r.comparison.matched > 0);
  assert.ok(paired.length > 0 && paired.length < inside.length && inside.length < ALL.length, "the fixtures start before the window, and inside it with and without timings");
  assert.equal(await msOf(cdp, "#window-saved"), realized(paired));
  const figure = await run(cdp, () => document.getElementById("window-saved").textContent);
  const left = inside.length - paired.length;
  assert.equal((await windowLines(cdp))[0], `Last 30 UTC days, from 21 Nov to 20 Dec 2026: ${figure} saved, gross, from ${paired.length} of ${inside.length} run attempts; ${left} ${left === 1 ? "has" : "have"} no command with both timings and ${left === 1 ? "is" : "are"} left out. No filters: all branches and workflows.`);
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
  await shot(cdp, "history-oldest-page");
});

test("the headline names the filters it covers, and says how far back the pages are loaded", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  assert.match(await scopeOf(cdp), /^84 run attempts started from .+ \(UTC\)\. No filters: all branches and workflows\. Coverage: partial: older attempts not loaded\. Gross: /);
  await setField(cdp, "#f-source", "pull_request");
  const prs = PAGE1.filter((r) => r.run.ref_kind === "pull_request");
  assert.match(await scopeOf(cdp), new RegExp(`^${prs.length} of 84 loaded run attempts match the filters, started from .+ \\(UTC\\)\\. Filters: Pull requests\\. Coverage: partial: older attempts not loaded\\.`));
  await setField(cdp, "#f-workflow", "101");
  await setField(cdp, "#f-query", "feature");
  const some = prs.filter((r) => r.run.workflow_id === 101 && r.branch !== null && r.branch.toLowerCase().includes("feature"));
  assert.ok(some.length > 0 && some.length < prs.length);
  assert.match(await scopeOf(cdp), new RegExp(`^${some.length} of 84 loaded run attempts match the filters, started .+ \\(UTC\\)\\. Filters: Pull requests, workflow CI, “feature”\\. Coverage: partial: older attempts not loaded\\. Gross: `));
  // The blocks of totals below say the same: which attempts, under which filters, and that more is unloaded.
  const covers = await coversOf(cdp);
  assert.equal(covers.length, 4);
  assert.ok(covers.every(([, words]) => words === covers[0][1]), JSON.stringify(covers));
  assert.match(covers[0][1], new RegExp(`^${some.length} of 84 loaded run attempts match the filters, started .+ \\(UTC\\)\\. Filters: Pull requests, workflow CI, “feature”\\. Coverage: partial: older attempts not loaded\\.$`));
  // With nothing matching, it still says what was asked for, and how much is loaded.
  await setField(cdp, "#f-query", "no-such-branch");
  assert.equal(await scopeOf(cdp), "No loaded run attempt matches the filters. 84 run attempts are loaded. Filters: Pull requests, workflow CI, “no-such-branch”. Coverage: partial: older attempts not loaded.");
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await press(cdp, "#f-clear");
  assert.match(await scopeOf(cdp), /^84 run attempts started from .+\. No filters: all branches and workflows\. Coverage: partial/);
  await clean(cdp, problems, logged, requests);
});

test("an expired session, a bad page or a failure stops the loading and leaves the totals as they were", async () => {
  for (const [reply, text, button] of [
    [plain(401, "Unauthorized"), /Your session ended\. Sign in again/, "Load older runs"],
    [json(page([{ ...PAGE2[0], job_names: ["build"] }], null)), /did not match the expected format/, "Try again"],
    [plain(503, "unavailable"), /server answered 503/, "Try again"],
    [null, /could not be loaded\. Check the connection and try again\./, "Try again"],
  ]) {
    const asked = [];
    const answer = (request) => {
      if (!request.url.includes("/data.json")) return null;
      asked.push(request.url);
      return reply;
    };
    const { cdp, problems, requests } = await open(pages.history, HISTORY, DESKTOP, { answer });
    await until(cdp, (s) => new RegExp(s).test(document.getElementById("coverage").textContent), text.source);
    await quiet(200);
    assert.deepEqual(asked, [`${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`], "asked once, and never again by itself");
    assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
    assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr.run").length), 84);
    assert.deepEqual(await buttonsOf(cdp), [button], "the existing button stays");
    assert.match(await scopeOf(cdp), /Coverage: partial: older attempts not loaded\./);
    if (reply?.status === 401) {
      assert.equal(await run(cdp, () => document.querySelector("#coverage a[href^='/auth/login']").getAttribute("href")), `/auth/login?return=${encodeURIComponent(PATH)}`);
      assert.equal(await run(cdp, () => location.pathname), PATH, "the page never sends itself to sign in");
      assert.deepEqual(requests.filter((r) => r.url.includes("/auth/login")), [], "and never asks for the sign-in page");
    }
    assert.deepEqual(problems, []);
  }
});

test("a refused cursor stops the loading at once, and Reload takes the newest page and loads on from it without mixing reads", async () => {
  const asked = [];
  const state = { refuse: true };
  const answer = (request) => {
    if (request.url === `${HISTORY}/data.json`) {
      asked.push(0);
      return json(FRESH_CHAIN);
    }
    const i = chainIndex(request.url);
    if (i < 1) return null;
    asked.push(i);
    return i === 3 && state.refuse ? plain(400, "Bad Request") : json(chainPage(i));
  };
  const { cdp, problems, logged, requests } = await open(pages.paged, HISTORY, DESKTOP, { answer });
  await until(cdp, () => /can no longer continue from where this page left off/.test(document.getElementById("coverage").textContent));
  await quiet();
  assert.deepEqual(asked, [1, 2, 3], "the refused page is asked for once, and nothing retries");
  const held = CHAIN.slice(0, 3).flat();
  assert.deepEqual((await keysShown(cdp)).sort(), held.map(keyOf).sort(), "what was loaded stays");
  assert.equal(await exactOf(cdp, "#saved"), realized(held), "the totals stay as they were");
  assert.match(await scopeOf(cdp), /Coverage: partial: older attempts not loaded\./);
  assert.deepEqual(await buttonsOf(cdp), ["Reload from the newest runs"], "the stale cursor is not offered again");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#more button")].map((b) => b.textContent)), ["Reload from the newest runs"]);
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await run(cdp, () => window.scrollTo(0, 0));
  await shot(cdp, "history-cursor-refused");
  // Reload starts again from the newest page, and older pages follow from it.
  state.refuse = false;
  await press(cdp, "#coverage button");
  await oldestReached(cdp);
  await quiet();
  assert.deepEqual(asked, [1, 2, 3, 0, 1, 2, 3, 4, 5, 6]);
  const fresh = [NEWER, ...CHAIN[0].slice(0, 19), ...CHAIN.slice(1).flat()];
  assert.deepEqual((await keysShown(cdp)).sort(), fresh.map(keyOf).sort(), "only the new read is held");
  assert.ok(!(await keysShown(cdp)).includes(keyOf(CHAIN[0][19])), "nothing from the read before the cursor went stale");
  assert.equal(await exactOf(cdp, "#saved"), realized(fresh));
  assert.equal((await flightOf(cdp)).most, 1);
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

test("a 429 stops the loading where it is, and the button asks again from there", async () => {
  const asked = [];
  const state = { limited: true };
  const answer = (request) => {
    const i = chainIndex(request.url);
    if (i < 1) return null;
    asked.push(i);
    return i === 3 && state.limited ? plain(429, "Too Many Requests") : json(chainPage(i));
  };
  const { cdp, problems, logged, requests } = await open(pages.paged, HISTORY, DESKTOP, { answer });
  await until(cdp, () => /the server answered 429/.test(document.getElementById("coverage").textContent));
  await quiet();
  assert.deepEqual(asked, [1, 2, 3], "the limited page is asked for once, and nothing retries");
  const held = CHAIN.slice(0, 3).flat();
  assert.equal(await exactOf(cdp, "#saved"), realized(held));
  assert.deepEqual((await keysShown(cdp)).sort(), held.map(keyOf).sort());
  assert.match(await coverageOf(cdp), /The older runs could not be loaded: the server answered 429\./);
  assert.deepEqual(await buttonsOf(cdp), ["Try again"], "the existing button stays");
  assert.match(await scopeOf(cdp), /Coverage: partial: older attempts not loaded\./);
  assert.equal(await run(cdp, () => location.pathname), PATH, "the page stays where it is");
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await run(cdp, () => window.scrollTo(0, 0));
  await shot(cdp, "history-limited");
  // Asking again goes on from the same page, to the end.
  state.limited = false;
  await press(cdp, "#coverage button");
  await oldestReached(cdp);
  await quiet();
  assert.deepEqual(asked, [1, 2, 3, 3, 4, 5, 6]);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.equal((await flightOf(cdp)).most, 1);
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

test("a failure that may pass keeps the cursor, and the button tries the same page again", async () => {
  const replies = [null, plain(503, "unavailable"), json(page(PAGE2, null))];
  const asked = [];
  const answer = (request) => {
    if (!request.url.startsWith(`${HISTORY}/data.json`)) return null;
    asked.push(request.url);
    return replies[asked.length - 1] ?? null;
  };
  const { cdp, problems } = await open(pages.history, HISTORY, DESKTOP, { answer });
  await until(cdp, () => /could not be loaded\. Check the connection and try again\./.test(document.getElementById("coverage").textContent));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.match(await coverageOf(cdp), /Try again/);
  await press(cdp, "#coverage button");
  await until(cdp, () => /server answered 503\./.test(document.getElementById("coverage").textContent));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  await press(cdp, "#coverage button");
  await until(cdp, () => document.querySelectorAll("#rows tr.run").length === 124);
  assert.equal(await exactOf(cdp, "#saved"), realized(unique([...PAGE1, ...PAGE2])));
  assert.deepEqual(asked, Array(3).fill(`${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`));
  assert.doesNotMatch(await coverageOf(cdp), /Try again|could not be loaded/);
  assert.deepEqual(problems, []);
});

test("loading on its own stops after 25 older pages, says so, and the button goes on", async () => {
  const asked = [];
  const answer = (request) => {
    const m = /\/data\.json\?before=e([0-9]+)$/.exec(request.url);
    if (!m) return null;
    asked.push(Number(m[1]));
    return json(endlessPage(Number(m[1])));
  };
  const { cdp, problems, logged, requests } = await open(pages.endless, HISTORY, DESKTOP, { answer });
  const stopped = () => until(cdp, () => /Loading on its own stopped after 25 older pages\./.test(document.getElementById("coverage").textContent));
  await stopped();
  await quiet();
  assert.deepEqual(asked, Array.from({ length: 25 }, (_, i) => i + 1), "twenty-five older pages, one after the other, and no more");
  assert.equal((await flightOf(cdp)).most, 1);
  assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr.run").length), 26);
  assert.match(await scopeOf(cdp), /Coverage: partial: older attempts not loaded\./);
  assert.match(await coverageOf(cdp), /^26 run attempts loaded, newest first\. Older attempts are not loaded yet, and no total includes them\. Loading on its own stopped after 25 older pages\./);
  assert.deepEqual(await buttonsOf(cdp), ["Load older runs"], "the existing button stays");
  assert.doesNotMatch(await wordsOf(cdp), NET);
  // The button goes on from there, another 25 at most.
  await press(cdp, "#coverage button");
  await until(cdp, () => document.querySelectorAll("#rows tr.run").length === 51 && /stopped after 25 older pages/.test(document.getElementById("coverage").textContent));
  await quiet();
  assert.deepEqual(asked, Array.from({ length: 50 }, (_, i) => i + 1));
  assert.equal((await flightOf(cdp)).most, 1);
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

const WINDOW = "Last 30 UTC days, from 21 Nov to 20 Dec 2026: ";
const NO_FILTERS = "No filters: all branches and workflows.";
const BADGE = "The README badge is a different measurement: saved time after Stoop's own overhead is taken off, from Stoop Metrics, over CI jobs only.";

test("the last 30 UTC days show only once the oldest page was reached, on the README badge's own 30 dates", async () => {
  // The window is the 30 dates that end today, and an attempt belongs to the day it started: a day and a
  // minute before the first date is outside it, and so is tomorrow.
  assert.equal(FIRST * 86400, Date.parse("2026-11-21T00:00:00Z") / 1000);
  assert.equal(realized([EDGE.today, EDGE.first]), 55000);
  const reached = await open(pages.windowAll);
  assert.equal(await run(reached.cdp, () => document.getElementById("window").hidden), false);
  assert.deepEqual(await windowLines(reached.cdp), [`${WINDOW}55 s saved, gross, from 2 run attempts. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(reached.cdp, "#window-saved"), 55000);
  assert.equal(await exactOf(reached.cdp, "#window-saved"), 55000);
  assert.match(await scopeOf(reached.cdp), new RegExp(escapeRe(OLDEST)));
  assert.doesNotMatch(await wordsOf(reached.cdp), NET);
  await clean(reached.cdp, reached.problems, reached.logged, reached.requests);
  // Before it was reached the page cannot say which of those dates it holds, however far back it has read:
  // an attempt that started before the window is held, and it still does not show.
  assert.ok(FIXTURES.windowOlder.rows.some((r) => r.run.started_at < FIRST * 86400));
  for (const name of ["windowOlder", "windowRecent", "windowEdge", "history"]) {
    const { cdp } = await open(pages[name]);
    assert.equal(await run(cdp, () => document.getElementById("window").hidden), true, name);
    assert.deepEqual(await windowLines(cdp), [], name);
    assert.match(await scopeOf(cdp), /Coverage: partial: older attempts not loaded\./, name);
  }
  // A run's own page has none.
  const single = await open(pages.single, `${HISTORY}/runs/${SINGLE.run.id}/attempts/1`);
  assert.equal(await run(single.cdp, () => document.getElementById("window").hidden), true);
});

test("the 30 day line follows the filters, and names them", async () => {
  const { cdp } = await open(pages.windowAll);
  await setField(cdp, "#f-source", "branch");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}55 s saved, gross, from 2 run attempts. Filters: Branches.`, BADGE]);
  await setField(cdp, "#f-source", "merge_queue");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}no run attempt matches the filters. Filters: Merge queue.`, BADGE]);
  assert.match(await scopeOf(cdp), /Filters: Merge queue\./);
  await setField(cdp, "#f-source", "all");
  await setField(cdp, "#f-query", "mai");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}55 s saved, gross, from 2 run attempts. Filters: “mai”.`, BADGE]);
  await setField(cdp, "#f-query", "");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}55 s saved, gross, from 2 run attempts. ${NO_FILTERS}`, BADGE]);
  // With no attempt in the window at all, it says so, not that none was measured.
  const none = await open(pages.windowOnlyBefore);
  assert.deepEqual(await windowLines(none.cdp), [`${WINDOW}no run attempts started. ${NO_FILTERS}`, BADGE]);
});

test("the 30 day line counts only attempts with a command that has both timings, and says how many it left out", async () => {
  // Two attempts with a measurement, two whose comparison holds only commands without both timings, and one
  // with only its older figure: the sum is the two, and the line says so. One attempt before the window and
  // one after it are not in it at all.
  const mixed = await open(pages.windowMixed);
  assert.equal(realized(MIX.paired), 55000);
  assert.ok(MIX.unpaired.every((r) => r.comparison.matched === 0 && r.comparison.unmatched === 3), "these comparisons hold nothing paired");
  assert.equal(MIX.older.comparison, undefined);
  assert.deepEqual(await windowLines(mixed.cdp), [`${WINDOW}55 s saved, gross, from 2 of 5 run attempts; 3 have no command with both timings and are left out. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(mixed.cdp, "#window-saved"), 55000);
  // The same line with the filters on, still counting the same two and the same three.
  await setField(mixed.cdp, "#f-source", "branch");
  assert.deepEqual(await windowLines(mixed.cdp), [`${WINDOW}55 s saved, gross, from 2 of 5 run attempts; 3 have no command with both timings and are left out. Filters: Branches.`, BADGE]);
  assert.doesNotMatch(await wordsOf(mixed.cdp), NET);
  await shot(mixed.cdp, "history-window-mixed");
  // A version 2 record with no comparison at all is one of the attempts without timings too.
  const bare = await open(pages.windowBare);
  assert.deepEqual(await windowLines(bare.cdp), [`${WINDOW}55 s saved, gross, from 2 of 4 run attempts; 2 have no command with both timings and are left out. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(bare.cdp, "#window-saved"), 55000);
});

test("a 30 day window with no paired command is not measured, and a measured zero is still zero", async () => {
  // Every attempt here lacks a command with both timings, in three different ways, and the line does not
  // say 0 s: the attempt's own details already say "Not measured" for the same data.
  const unmeasured = await open(pages.windowUnmeasured);
  assert.ok(FIXTURES.windowUnmeasured.rows.filter((r) => r.run.started_at >= FIRST * 86400).every((r) => !r.comparison || r.comparison.matched === 0));
  assert.deepEqual(await windowLines(unmeasured.cdp), [`${WINDOW}not measured, as no command in the 4 run attempts has both timings. ${NO_FILTERS}`, BADGE]);
  assert.equal(await run(unmeasured.cdp, () => document.getElementById("window-saved")), null, "no figure to read");
  assert.doesNotMatch((await windowLines(unmeasured.cdp))[0], /saved|\b0 s\b/);
  await press(unmeasured.cdp, `#rows tr.run[data-key="${keyOf(MIX.unpaired[0])}"] .toggle`);
  assert.match(await run(unmeasured.cdp, () => document.querySelector("tr.detail .cmp-facts").textContent), /Not measured: no command in this attempt has both timings\./);
  assert.doesNotMatch(await wordsOf(unmeasured.cdp), NET);
  await shot(unmeasured.cdp, "history-window-unmeasured");
  const one = await open(pages.windowOneUnmeasured);
  assert.deepEqual(await windowLines(one.cdp), [`${WINDOW}not measured, as no command in the 1 run attempt has both timings. ${NO_FILTERS}`, BADGE]);
  // Every command ran, so Full and Stooped are the same and Saved is a measured 0.
  assert.deepEqual([MIX.zero.comparison.matched, MIX.zero.comparison.without_ms === MIX.zero.comparison.with_ms, MIX.zero.savings.realized_ms], [1, true, 0]);
  const zero = await open(pages.windowZero);
  assert.deepEqual(await windowLines(zero.cdp), [`${WINDOW}0 s saved, gross, from 1 run attempt. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(zero.cdp, "#window-saved"), 0);
  assert.equal(await exactOf(zero.cdp, "#window-saved"), 0);
  // A measured zero beside an attempt without timings: the zero counts, the other is left out.
  const both = await open(pages.windowZeroMixed);
  assert.deepEqual(await windowLines(both.cdp), [`${WINDOW}0 s saved, gross, from 1 of 2 run attempts; 1 has no command with both timings and is left out. ${NO_FILTERS}`, BADGE]);
});

test("a long workflow name or branch search stays inside the headline, the statements and the 30 day line on a narrow screen", async () => {
  assert.equal(LONG.length, 80);
  const { cdp, problems, logged, requests } = await open(pages.longNames, HISTORY, SMALL);
  await wideFaces(cdp);
  const inScope = "#scope, .covers, #window p, #filtered p";
  const fits = async (label) => {
    assert.deepEqual(await spill(cdp, inScope), [], `${label}: text leaves its box`);
    const o = await overflow(cdp);
    assert.ok(o.page <= o.vw, `${label}: the page scrolls sideways: ${o.page} > ${o.vw}; past the edge: ${o.out.join("; ")}`);
    assert.deepEqual(o.out, [], `${label}: elements leave the screen`);
    assert.equal(await run(cdp, () => document.getElementById("top").scrollWidth <= document.getElementById("top").clientWidth), true, `${label}: the headline band is cutting something off`);
  };
  await fits("no filters");
  assert.equal(await run(cdp, () => getComputedStyle(document.getElementById("scope")).overflowWrap), "anywhere");
  // The workflow's 80 character name, in the headline, in the statement over each block of totals, in the strip
  // and in the 30 day line.
  await setField(cdp, "#f-workflow", "505");
  assert.match(await scopeOf(cdp), new RegExp(`Filters: workflow ${LONG}\\.`));
  assert.deepEqual((await coversOf(cdp)).filter(([, words]) => !words.includes(`Filters: workflow ${LONG}.`)), []);
  assert.match((await windowLines(cdp))[0], new RegExp(`27 s saved, gross, from 2 run attempts\\. Filters: workflow ${LONG}\\.$`));
  assert.equal(await run(cdp, (v) => document.querySelector("#filtered p").textContent.includes(v), LONG), true);
  await fits("a workflow name of 80 characters");
  await shot(cdp, "history-long-workflow");
  // And a search for the branch, also 80 characters: both together.
  await setField(cdp, "#f-query", LONG);
  assert.match(await scopeOf(cdp), new RegExp(`Filters: workflow ${LONG}, “${LONG}”\\.`));
  assert.match((await windowLines(cdp))[0], new RegExp(`Filters: workflow ${LONG}, “${LONG}”\\.$`));
  await fits("a workflow name and a search of 80 characters each");
  // With nothing matching, the same statements still hold the values, and still fit.
  await setField(cdp, "#f-query", `${LONG}-and-more`);
  assert.match(await scopeOf(cdp), /^No loaded run attempt matches the filters\. 3 run attempts are loaded\. Filters: workflow /);
  await fits("a search that matches nothing");
  // Past 80 characters the page cuts the value short, and what it shows wraps as well.
  await setField(cdp, "#f-query", "q".repeat(120));
  assert.match(await scopeOf(cdp), new RegExp(`“${"q".repeat(79)}…”`));
  await fits("a search of 120 characters");
  await shotOf(cdp, "headline-long-filters-small", "#top");
  await clean(cdp, problems, logged, requests);
});

// Saved and everything figured from it is gross. The README badge reading is the one figure that is net, so a page
// says the word only inside that reading, and only when an attempt it loaded carries one; a run's own page shows
// none, whatever its attempt carries.
test("a page says net only in the README badge reading, and only when a loaded attempt carries one", async () => {
  const where = {
    single: `${HISTORY}/runs/${SINGLE.run.id}/attempts/1`, reserved: RESERVED, reservedRun: `${RESERVED}/runs/${PAGE1[3].run.id}/attempts/${PAGE1[3].run.attempt}`,
    readingRun: `${HISTORY}/runs/${READ.run.id}/attempts/1`,
  };
  let shown = 0;
  for (const name of Object.keys(pages)) {
    const url = where[name] ?? HISTORY;
    const { cdp, problems } = await open(pages[name], url);
    const carried = !url.includes("/runs/") && FIXTURES[name].rows.some((r) => Object.hasOwn(r, "badge_snapshot"));
    assert.equal(await run(cdp, () => document.getElementById("reading").hidden), !carried, name);
    if (carried) {
      shown += 1;
      assert.match(await run(cdp, () => document.getElementById("reading").textContent), NET, name);
      assert.doesNotMatch(await wordsOf(cdp, "#reading"), NET, name);
    } else assert.doesNotMatch(await wordsOf(cdp), NET, name);
    assert.deepEqual(problems, [], name);
  }
  assert.ok(shown >= BADGE_CASES.length, `${shown} pages showed a reading`);
});

test("signing out while older pages are loading leaves nothing to draw on, and no error", async () => {
  const answer = (request) => {
    if (request.url === `${ORIGIN}/auth/logout`) return { status: 303, headers: { location: "/" }, body: "" };
    return chainIndex(request.url) === 1 ? json(page(PRIVATE_CHAIN[1], "p2", { mode: "private" })) : null;
  };
  const { cdp, problems } = await open(pages.privatePaged, HISTORY, DESKTOP, { answer, hold: true });
  await quiet(200);
  assert.equal((await flightOf(cdp)).now, 1, "the first older page is in flight");
  await press(cdp, "#signout");
  await until(cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  await run(cdp, () => window.__release());
  await quiet();
  assert.deepEqual(problems, [], "the late page did not throw");
  assert.match(await run(cdp, () => document.getElementById("main").textContent), /You are signed out/);
  assert.equal(await run(cdp, () => document.getElementById("stoop-data")), null);
  assert.deepEqual((await flightOf(cdp)).asked, [`${PATH}/data.json?before=p1`], "nothing more was asked for once signed out");
});

// Where keyboard focus is, and whether it is the very control that had it before: the page redraws a block by
// drawing new nodes, so the same control is a new node with the same kind, address, class and place.
const focusNow = (cdp) => run(cdp, () => {
  const at = document.activeElement;
  return {
    tag: at.localName, href: at.getAttribute("href"), cls: at.getAttribute("class"), home: at.closest("[id]")?.id ?? null,
    sameNode: at === window.__was, oldNodeStillDrawn: window.__was?.isConnected ?? null,
  };
});

test("a page of older runs arriving keeps keyboard focus on the control a reader is on, in a row, in its details or elsewhere in the report", async () => {
  const answer = (request) => (chainIndex(request.url) >= 1 ? json(chainPage(chainIndex(request.url))) : null);
  const row = CHAIN[0].find((r) => r.run.ref_kind === "pull_request" && r.run.pr_number !== null);
  const tr = `#run-${keyOf(row).replace("/", "-")}`;
  const controls = [
    // [what it is, where it is, whether the run's details must be opened first]
    ["the row's toggle", `${tr} .toggle`, false],
    ["the run's page link", `${tr} .c-run > a`, false],
    ["the run's GitHub link", `${tr} .c-run .sub a`, false],
    ["the pull request link in the row", `${tr} .c-source a.ext`, false],
    ["Run on GitHub, in the opened details", `${tr}-detail .links a[href*="/actions/runs/"]`, true],
    ["the commit link, in the opened details", `${tr}-detail .links a[href*="/commit/"]`, true],
    ["the attempt as JSON, in the opened details", `${tr}-detail .links a[download]`, true],
    ["a link in the headline's attention list", "#attention-list a", false],
    ["a line in the breakdown", "#by-source a.drill", false],
    ["the JSON link under the overview", "#coverage a[download]", false],
  ];
  for (const [name, selector, details] of controls) {
    const { cdp, problems } = await open(pages.paged, HISTORY, DESKTOP, { answer, hold: true });
    if (details) await press(cdp, `${tr} .toggle`);
    // The older page is held, so the reader has time to get to the control. Take focus there, and keep a hold
    // of the node, to tell afterwards that what has focus is a new one.
    const was = await run(cdp, (s) => {
      const el = document.querySelector(s);
      if (!el) throw new Error(`nothing matches ${s}`);
      el.focus();
      window.__was = el;
      return { tag: el.localName, href: el.getAttribute("href"), cls: el.getAttribute("class"), home: el.closest("[id]").id };
    }, selector);
    assert.equal((await focusNow(cdp)).sameNode, true, `${name}: it took focus`);
    await run(cdp, () => window.__release());
    await oldestReached(cdp);
    const now = await focusNow(cdp);
    assert.equal(now.sameNode, false, `${name}: the redraw drew a new control`);
    assert.equal(now.oldNodeStillDrawn, false, `${name}: and the one that had focus is gone`);
    assert.deepEqual([now.tag, now.href, now.cls, now.home], [was.tag, was.href, was.cls, was.home], `${name}: focus is on the same control`);
    assert.deepEqual(problems, [], name);
  }
});

test("focus follows the control, not its place, when a redraw changes the order of a block", async () => {
  const answer = (request) => (request.url === `${HISTORY}/data.json?before=f1` ? json(flipPage(1)) : null);
  const { cdp, problems } = await open(pages.flip, HISTORY, DESKTOP, { answer, hold: true });
  const order = () => run(cdp, () => [...document.querySelectorAll("#by-workflow a.drill")].map((a) => a.getAttribute("href")));
  assert.deepEqual(await order(), ["#ledger?workflow=101", "#ledger?workflow=202"]);
  await run(cdp, () => {
    const a = document.querySelector('#by-workflow a.drill[href="#ledger?workflow=101"]');
    a.focus();
    window.__was = a;
  });
  await run(cdp, () => window.__release());
  await oldestReached(cdp);
  assert.deepEqual(await order(), ["#ledger?workflow=202", "#ledger?workflow=101"], "the lines changed places");
  const now = await focusNow(cdp);
  assert.equal(now.sameNode, false, "the redraw drew a new control");
  assert.deepEqual([now.tag, now.href, now.home], ["a", "#ledger?workflow=101", "by-workflow"], "focus stayed with the control it was on, now second in its block");
  assert.deepEqual(problems, []);
});

test("a control that is no longer drawn is not swapped for another, and a reader typing elsewhere keeps their place", async () => {
  // A refused cursor, then Reload: the newer read of the first page drops the last row of the old one, and a
  // link in that row had focus. Nothing else may take it, and nothing may throw.
  const state = { refuse: true };
  const answer = (request) => {
    if (request.url === `${HISTORY}/data.json`) return json(FRESH_CHAIN);
    const i = chainIndex(request.url);
    if (i < 1) return null;
    return i === 3 && state.refuse ? plain(400, "Bad Request") : json(chainPage(i));
  };
  const gone = CHAIN[0][19];
  assert.ok(!FRESH_CHAIN.rows.some((r) => keyOf(r) === keyOf(gone)) && !CHAIN.slice(1).flat().some((r) => keyOf(r) === keyOf(gone)));
  const reload = await open(pages.paged, HISTORY, DESKTOP, { answer });
  await until(reload.cdp, () => /can no longer continue from where this page left off/.test(document.getElementById("coverage").textContent));
  state.refuse = false;
  await run(reload.cdp, (k) => document.querySelector(`#run-${k.replace("/", "-")} .c-run > a`).focus(), keyOf(gone));
  // A click event sent to the button, so that focus stays where the reader put it.
  await run(reload.cdp, () => document.querySelector("#coverage button").click());
  await oldestReached(reload.cdp);
  assert.ok(!(await keysShown(reload.cdp)).includes(keyOf(gone)), "the row is gone");
  assert.equal(await run(reload.cdp, () => document.activeElement === document.body), true, "focus did not move to another control");
  assert.deepEqual(reload.problems, []);
  // A reader typing in the filter keeps the field, the text and the caret while pages arrive.
  const typing = await open(pages.paged, HISTORY, DESKTOP, { answer: (request) => (chainIndex(request.url) >= 1 ? json(chainPage(chainIndex(request.url))) : null), hold: true });
  await run(typing.cdp, () => {
    const q = document.getElementById("f-query");
    q.focus();
    q.value = "feature";
    q.dispatchEvent(new Event("input", { bubbles: true }));
    q.setSelectionRange(2, 5);
  });
  await run(typing.cdp, () => window.__release());
  await oldestReached(typing.cdp);
  assert.deepEqual(await run(typing.cdp, () => [document.activeElement.id, document.activeElement.value, document.activeElement.selectionStart, document.activeElement.selectionEnd]), ["f-query", "feature", 2, 5]);
  assert.deepEqual(typing.problems, []);
});

test("a run opens with its links, jobs, evidence and command timing", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  const r = ALL[100];
  const key = keyOf(r);
  await press(cdp, `#rows tr.run[data-key="${key}"] .toggle`);
  const detail = await run(cdp, (k) => {
    const row = document.querySelector(`#rows tr.run[data-key="${k}"]`);
    const panel = row.nextElementSibling;
    return {
      expanded: row.querySelector(".toggle").getAttribute("aria-expanded"),
      detail: panel.classList.contains("detail"),
      links: [...panel.querySelectorAll(".links a")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("download")]),
      facts: Object.fromEntries([...panel.querySelectorAll(".facts dl > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector("dd").textContent])),
      commands: panel.querySelectorAll(".cmd-table tbody tr").length,
      first: [...panel.querySelectorAll(".cmd-table tbody tr:first-child td")].map((td) => td.textContent),
      focused: document.activeElement?.closest("tr")?.dataset.key,
    };
  }, key);
  assert.equal(detail.expanded, "true");
  assert.ok(detail.detail);
  assert.equal(detail.focused, key, "focus stays on the row's control");
  assert.deepEqual(detail.links.map(([, href]) => href), [
    `/${REPO}/runs/${r.run.id}/attempts/1`,
    `https://github.com/${REPO}/actions/runs/${r.run.id}/attempts/1`,
    `https://github.com/${REPO}/commit/${r.run.head_sha}`,
    ...(r.run.pr_number !== null ? [`https://github.com/${REPO}/pull/${r.run.pr_number}`] : []),
    `/${REPO}/runs/${r.run.id}/attempts/1/data.json`,
  ]);
  assert.equal(detail.links[0][0], "Open this attempt's page");
  // The run number in the row is the way to the attempt's own page.
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-run > a`).getAttribute("href"), key), `/${REPO}/runs/${r.run.id}/attempts/1`);
  assert.equal(detail.links.at(-1)[2], `example-widgets-run-${r.run.id}-attempt-1.json`);
  assert.equal(detail.facts["Read in full"], String(r.totals.tracked));
  assert.equal(detail.facts["Exited early"], String(r.totals.exited_early));
  assert.equal(detail.facts["Commands without both timings"], String(r.savings.unknown));
  assert.equal(detail.commands, 12);
  // The heaviest command comes first, with its own pair; a command without both timings says so.
  const weight = (c) => Math.max(c.without_ms ?? 0, c.ms ?? 0, c.prior_ms ?? 0);
  const heaviest = r.commands.slice().sort((a, b) => weight(b) - weight(a) || a.cmd.localeCompare(b.cmd))[0];
  assert.equal(detail.first[0], heaviest.cmd.slice(0, 12));
  assert.deepEqual(await run(cdp, (k) => [...document.querySelector(`#rows tr.run[data-key="${k}"]`).nextElementSibling.querySelectorAll(".cmd-table thead th")].map((th) => th.textContent), key),
    ["Command digest", "Outcome", "Full", "Stooped", "Saved"]);
  assert.ok(r.commands.some((c) => !Object.hasOwn(c, "without_ms")) && await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"]`).nextElementSibling.querySelector(".cmd-table").textContent.includes("not paired"), key));
  // The run's own comparison sits above its facts, on its own scale.
  const own = await run(cdp, (k) => [...document.querySelector(`#rows tr.run[data-key="${k}"]`).nextElementSibling.querySelectorAll(".cmp-facts .pval")].map((v) => Number(v.dataset.ms)), key);
  assert.deepEqual(own, [r.comparison.without_ms, r.comparison.with_ms]);
  await shot(cdp, "history-run-open");
  // Without command detail, or with an empty list, the panel says which.
  await press(cdp, `#rows tr.run[data-key="${keyOf(ALL[95])}"] .toggle`);
  assert.match(await run(cdp, () => document.querySelector("tr.detail").textContent), /published command detail, and it listed no commands/);
  await press(cdp, `#rows tr.run[data-key="${keyOf(ALL[96])}"] .toggle`);
  assert.match(await run(cdp, () => document.querySelector("tr.detail").textContent), /Command detail was not published/);
  // Selecting a bar in the per-run chart opens that run in the ledger.
  const target = keyOf(ALL[110]);
  await press(cdp, `#plot-runs .slot[data-key="${target}"]`);
  assert.equal(await run(cdp, () => document.querySelector("tr.run.open")?.dataset.key), target);
  assert.equal(await run(cdp, (k) => document.querySelector(`#plot-runs .slot[data-key="${k}"]`).classList.contains("sel"), target), true);
  await clean(cdp, problems, logged, requests);
});

test("zero, unknown and unavailable stay distinct in the ledger", async () => {
  const { cdp } = await open(pages.history);
  const cell = (r, c) => run(cdp, (k, col) => document.querySelector(`#rows tr.run[data-key="${k}"] .${col}`).textContent, keyOf(r), c);
  const saved = (r) => run(cdp, (k) => {
    const c = document.querySelector(`#rows tr.run[data-key="${k}"] .c-saved`);
    return [c.querySelector(".num, .na").textContent, c.querySelector(".gapnote")?.textContent ?? null];
  }, keyOf(r));
  // Commands without both timings are left out of Saved on their own: never added to it, never a skip.
  assert.deepEqual(await saved(ALL[110]), ["0 s", "2 untimed, left out"]);
  assert.deepEqual(await saved(ALL[105]), ["0 s", null]);
  assert.equal(await cell(ALL[105], "c-saved"), "Saved 0 s");
  // Untimed savings are not measured, not free; a record with no pairs is not paired, not zero.
  assert.equal(await cell(ALL[110], "c-cost"), "Est. cost Not measured");
  assert.match(await cell(ALL[110], "c-cmp"), /^Full .+, Stooped .+$/);
  const older = PAGE1.find((r) => r.v === 1 && r.savings.realized_ms > 0);
  assert.equal(await cell(older, "c-cmp"), "Older record");
  assert.equal(await cell(older, "c-cost"), "Est. cost Not measured");
  assert.equal(await cell(older, "c-saved"), "Saved Not measured");
  assert.match(await cell(ALL[105], "c-gaps"), /No gaps|not fully read/);
  assert.match(await cell(ALL[110], "c-gaps"), /2 untimed/);
  assert.match(await cell(ALL[90], "c-source"), /Branch name not available/);
  assert.match(await cell(ALL[115], "c-source"), /Pull request \(number not available\)/);
  assert.match(await cell(ALL[85], "c-source"), /CI$/, "a missing name falls back to the workflow's known name");
  // Unknown time is said to be left out, never counted as zero.
  const why = await run(cdp, () => [...document.querySelectorAll(".tally > div")].find((d) => d.querySelector("dt").textContent === "Evidence gaps").querySelector(".why").textContent);
  assert.match(why, /^\d+ untimed commands?, \d+ unverified and \d+ conflicting receipts; only that work is left out$/);
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .gapnote`).title, keyOf(ALL[110])),
    "2 commands without both timings: their time is unknown and left out of Saved, and the rest of this run still counts.");
  const method = await run(cdp, () => document.getElementById("method").textContent);
  assert.match(method, /left out of every total rather than counted as zero, and only that time: the rest of its job and run still counts/);
  assert.match(method, /successful command can lack a timing/);
  assert.match(method, /missing price affects only the cost estimate/);
  // No sentence or title presumes an untimed command was a skip.
  const said = await run(cdp, () => `${document.getElementById("main").textContent} ${[...document.querySelectorAll("[title]")].map((n) => n.title).join(" ")}`);
  assert.doesNotMatch(said, /skips? or omissions?|untimed skips?|skips? untimed/i);
});

test("the cost needs no input: there is no price field, and runs sort by their estimated cost", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  assert.equal(await run(cdp, () => document.querySelectorAll("#s-price, [id^='s-price']").length), 0);
  assert.doesNotMatch(await run(cdp, () => document.getElementById("worth").textContent), /price per runner-minute/i);
  // Most first: priced runs by dollars, then priced zeros, then runs with nothing priced.
  await press(cdp, "#runs .sort[data-sort='cost']");
  const worth = (r) => (isMeasured(r) && (r.cost.priced_ms > 0 || (r.savings.realized_ms === 0 && !r.savings.unknown)) ? r.cost.usd_micros : -1);
  const shown = await keysShown(cdp);
  const values = shown.map((k) => worth(PAGE1.find((r) => keyOf(r) === k)));
  assert.deepEqual(values, values.slice().sort((a, b) => b - a));
  assert.equal(await run(cdp, () => document.querySelector("#runs th.c-cost").getAttribute("aria-sort")), "descending");
  const top = PAGE1.find((r) => keyOf(r) === shown[0]);
  assert.equal(await microsOf(cdp, "#cost"), costMicros(PAGE1), "sorting changes no total");
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-cost .num`).textContent, shown[0]),
    new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: top.cost.usd_micros < 1e6 ? 4 : 2 }).format(top.cost.usd_micros / 1e6));
  // By Saved: most first, then older records with no Full and Stooped and runs with no paired command, last.
  await press(cdp, "#runs .sort[data-sort='saved']");
  const saves = (await keysShown(cdp)).map((k) => PAGE1.find((r) => keyOf(r) === k)).map((r) => (isMeasured(r) ? r.savings.realized_ms : -1));
  assert.deepEqual(saves, saves.slice().sort((a, b) => b - a));
  const unpricedRow = PAGE1.find((r) => r.v === 1 && r.savings.realized_ms > 0);
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-cost`).textContent, keyOf(unpricedRow)), "Est. cost Not measured");
  // A partly priced run says how much of its time the figure covers, and draws that share.
  const partRow = PAGE1.find((r) => r.comparison && r.cost.priced_ms > 0 && r.cost.unpriced_ms > 0);
  const part = await run(cdp, (k) => {
    const c = document.querySelector(`#rows tr.run[data-key="${k}"] .c-cost`);
    return { said: c.querySelector(".vh").textContent, drawn: c.querySelector(".cov").style.getPropertyValue("--w") };
  }, keyOf(partRow));
  assert.match(part.said, /^ for [0-9<]+% of Saved$/);
  assert.equal(parseFloat(part.drawn), (partRow.cost.priced_ms / partRow.savings.realized_ms) * 100);
  await clean(cdp, problems, logged, requests);
});

test("energy and carbon need no input: measured Saved at two averages, apart from the shadow, storing nothing", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  // Nothing to fill in: the section holds no control at all.
  assert.equal(await run(cdp, () => document.querySelectorAll("#worth input, #worth select, #worth textarea, #worth button, #s-watts, #s-grid, .field-error").length), 0);
  // The averages are named beside the figures, and their sources and arithmetic in the notes.
  const assumptions = await run(cdp, () => document.getElementById("assume").innerText);
  assert.match(assumptions, /2-vCPU.*half load.*5\.4\sW.*460\sg\sCO2e per kWh/);
  const method = await run(cdp, () => document.getElementById("method").textContent);
  for (const part of ["Cloud Carbon Footprint", "1.185", "Ember's 2025", "458.29 g CO2e per kWh", "Our World in Data"]) {
    assert.ok(method.includes(part), part);
  }
  // Every figure is Saved from measured records only: older records and untimed commands add nothing.
  const ms = realized(PAGE1);
  const kwh = kwhOf(ms);
  let s = await sumsOf(cdp);
  assert.deepEqual(Object.keys(s), ["Saved", "Energy", "Carbon", "Historical shadow estimate"]);
  assert.equal(s.Saved[0], `${hoursText(ms)}${NB}h`);
  assert.match(s.Saved[1], new RegExp(` across ${measured(PAGE1).length} measured runs in view; left out: ${PAGE1.length - compared(PAGE1).length} older runs, ${untimedOf(PAGE1)} untimed commands$`));
  assert.deepEqual(s.Energy, [kwhText(kwh), `${hoursText(ms)} h × 5.4 W ÷ 1,000`]);
  assert.deepEqual(s.Carbon, [co2Text(kwh * GRID_G), `${sig(kwh, 3)} kWh × 460 g CO2e/kWh`]);
  // Rounded, not wrong: the figure drawn is within two significant figures of the arithmetic.
  const drawn = Number(s.Energy[0].replace(`about${NB}`, "").replace(`${NB}kWh`, ""));
  assert.ok(kwh > 0.0001 && Math.abs(drawn - kwh) / kwh <= 0.05, `${s.Energy[0]} for ${kwh} kWh`);
  // The historical shadow estimate is figured the same way and kept apart.
  const shadowKwh = kwhOf(projectedOf(PAGE1));
  assert.deepEqual(s["Historical shadow estimate"], [`${kwhText(shadowKwh)} · ${co2Text(shadowKwh * GRID_G)}`,
    `The same averages applied to ${hoursText(projectedOf(PAGE1))} h of historical shadow estimate. Not included above.`]);
  // Filters carry through.
  await setField(cdp, "#f-source", "merge_queue");
  const queued = PAGE1.filter((r) => r.run.ref_kind === "merge_queue");
  s = await sumsOf(cdp);
  assert.ok(queued.length > 0 && realized(queued) !== ms);
  assert.deepEqual([s.Energy[0], s.Carbon[0]], [kwhText(kwhOf(realized(queued))), co2Text(kwhOf(realized(queued)) * GRID_G)]);
  // A measured zero is 0, energy and carbon too, even beside commands without both timings.
  await setField(cdp, "#f-source", "all");
  await setField(cdp, "#f-query", ALL[105].run.head_sha.slice(0, 8));
  s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy, s.Carbon], [[`0${NB}h`, "0 s across 1 measured run in view"], [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"], [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"]]);
  await setField(cdp, "#f-query", ALL[110].run.head_sha.slice(0, 8));
  s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy[0], s.Carbon[0]], [[`0${NB}h`, "0 s across 1 measured run in view; left out: 2 untimed commands"], `0${NB}kWh`, `0${NB}g${NB}CO2e`]);
  // With no run in view there is nothing to figure.
  await setField(cdp, "#f-query", "no-such-branch");
  assert.deepEqual(await sumsOf(cdp), { Saved: [null, "No run attempts in view, so there is nothing to estimate."] });
  await setField(cdp, "#f-query", "");
  assert.equal(await run(cdp, () => window.localStorage.length + window.sessionStorage.length), 0);
  await clean(cdp, problems, logged, requests);
  await shot(cdp, "history-worth");
  await shotOf(cdp, "worth-close-desktop", "#worth");
});

test("a run page is that attempt's own page, one step from every run", async () => {
  const url = `${HISTORY}/runs/${SINGLE.run.id}/attempts/1`;
  const { cdp, problems, logged, requests } = await open(pages.single, url);
  await clean(cdp, problems, logged, requests);
  assert.equal(await exactOf(cdp, "#saved"), SINGLE.savings.realized_ms);
  assert.equal(await run(cdp, () => document.getElementById("saved-note").textContent), "Saved");
  // The attempt's own page leads with its own comparison.
  assert.deepEqual([await msOf(cdp, "#cmp-full"), await msOf(cdp, "#cmp-stooped"), await msOf(cdp, "#saved")], [SINGLE.comparison.without_ms, SINGLE.comparison.with_ms, SINGLE.savings.realized_ms]);
  assert.deepEqual(await run(cdp, () => ["overview", "where", "trend", "ledger", "worth"].map((id) => document.getElementById(id).hidden)), [true, true, true, true, true]);
  assert.equal(await run(cdp, () => document.getElementById("attempt").hidden), false);
  assert.equal(await run(cdp, () => document.getElementById("title").textContent), `Run ${SINGLE.run.id}, attempt 1`);
  assert.equal(await run(cdp, () => document.title), `Run ${SINGLE.run.id}, attempt 1 · ${REPO} · stoop reports`);
  // The way back: the strip's first link, and the breadcrumb.
  assert.deepEqual(await run(cdp, () => [document.getElementById("back").hidden, document.getElementById("back").getAttribute("href"), document.getElementById("back").textContent]), [false, `/${REPO}`, "All runs"]);
  assert.deepEqual(await run(cdp, () => [document.getElementById("crumb-repo").getAttribute("href"), document.querySelector("#crumb-run [aria-current='page']").textContent]), [`/${REPO}`, `Run ${SINGLE.run.id} · attempt 1`]);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#section-links a")].map((a) => a.getAttribute("href"))), ["#attempt-summary", "#attempt-jobs", "#attempt-commands", "#method"]);
  // Where it came from, and the ways into the history from here.
  const facts = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("#attempt .facts .origin dl > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector("dd").textContent])));
  assert.equal(facts.Workflow, SINGLE.workflow);
  assert.equal(facts.Commit, SINGLE.run.head_sha.slice(0, 7));
  const links = await run(cdp, () => [...document.querySelectorAll("#attempt .links a")].map((a) => [a.textContent, a.getAttribute("href")]));
  assert.ok(links.every(([text]) => text !== "Open this attempt's page"), "the page does not link to itself");
  if (SINGLE.run.pr_number !== null) {
    assert.ok(links.some(([text, href]) => text === `Runs for pull request #${SINGLE.run.pr_number}` && href === `/${REPO}#ledger?q=%23${SINGLE.run.pr_number}`), JSON.stringify(links));
  }
  assert.ok(links.some(([text, href]) => text === "Runs of this workflow" && href === `/${REPO}#ledger?workflow=${SINGLE.run.workflow_id}`), JSON.stringify(links));
  assert.equal(await run(cdp, () => document.querySelectorAll(".cmd-table tbody tr").length), 1024);
  assert.match(await run(cdp, () => document.querySelector(".cmd-table").textContent), /Only the first 1,024 commands were published/);
  assert.equal(await run(cdp, () => document.querySelector(".jobsbar").getAttribute("aria-label").startsWith("Read in full:")), true);
  await shot(cdp, "run-page");
});

test("a run page on a phone keeps the way back in reach", async () => {
  const url = `${HISTORY}/runs/${SINGLE.run.id}/attempts/1`;
  const { cdp, problems, logged, requests } = await open(pages.single, url, MOBILE);
  const o = await overflow(cdp);
  assert.ok(o.page <= o.vw, `the page scrolls sideways: ${o.page} > ${o.vw}`);
  assert.deepEqual(o.out, [], "elements leave the screen");
  await run(cdp, () => window.scrollTo(0, document.getElementById("attempt-commands").offsetTop));
  await settle(cdp);
  const back = await run(cdp, () => {
    const r = document.getElementById("back").getBoundingClientRect();
    return { top: Math.round(r.top), height: Math.round(r.height), hit: document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest("#back") !== null };
  });
  assert.ok(back.top === 0 && back.hit && back.height >= 40, `the strip does not hold the way back: ${JSON.stringify(back)}`);
  await clean(cdp, problems, logged, requests);
  await run(cdp, () => window.scrollTo(0, 0));
  await shot(cdp, "run-page-mobile");
});

test("a private page signs out with its real origin and leaves nothing on screen", async () => {
  const posts = [];
  const answer = (request) => {
    if (request.url === `${ORIGIN}/auth/logout`) {
      posts.push(request);
      return { status: 303, headers: { location: "/" }, body: "" };
    }
    return null;
  };
  const { cdp, problems, logged, requests } = await open(pages.private, HISTORY, DESKTOP, { answer });
  assert.equal(await run(cdp, () => document.querySelector(".mode").textContent), "Private report");
  assert.equal(await run(cdp, () => document.getElementById("signout").hidden), false);
  await press(cdp, "#signout");
  await until(cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  assert.equal(await run(cdp, () => document.querySelector("#main a").getAttribute("href")), `/auth/login?return=${encodeURIComponent(`/${REPO}`)}`);
  assert.equal(await run(cdp, () => document.getElementById("sections")), null, "the strip goes with the report");
  assert.equal(await run(cdp, () => document.getElementById("stoop-data")), null, "the report's data leaves the page too");
  assert.equal(posts.length, 1);
  assert.equal(posts[0].method, "POST");
  const origin = Object.entries(posts[0].headers).find(([k]) => k.toLowerCase() === "origin")?.[1];
  assert.ok(origin === undefined || origin === ORIGIN, `sign-out carried Origin ${origin}`);
  assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr").length), 0);
  await clean(cdp, problems, logged, requests, [`${ORIGIN}/auth/logout`]);
});

test("a history with no shadow estimate shows no shadow label, key, column, line or prose", async () => {
  const { cdp, problems, logged, requests } = await open(pages.current);
  await clean(cdp, problems, logged, requests);
  await press(cdp, "#rows .toggle");
  const seen = await run(cdp, () => ({
    text: document.body.innerText,
    days: document.getElementById("table-days").textContent,
    labels: [...document.querySelectorAll("[aria-label], [title]")].map((n) => `${n.getAttribute("aria-label") ?? ""} ${n.getAttribute("title") ?? ""}`).join(" "),
    drawn: document.querySelectorAll(".l-shadow, .b-shadow, .shadowed, td.c-shadow, .sw.shadow:not([hidden] *)").length,
    headers: document.querySelectorAll("#runs thead th:not([hidden])").length,
    span: document.querySelector("#rows tr.detail td")?.getAttribute("colspan"),
    shown: document.querySelectorAll("[data-shadow]:not([hidden])").length,
  }));
  assert.doesNotMatch(seen.text, /shadow/i);
  assert.doesNotMatch(seen.days, /shadow/i);
  assert.doesNotMatch(seen.labels, /shadow/i);
  assert.deepEqual([seen.drawn, seen.headers, seen.span, seen.shown], [0, 8, "8", 0]);
  // The same page with older records that hold one shows it, marked historical and apart.
  const old = await open(pages.history);
  await clean(old.cdp, old.problems, old.logged, old.requests);
  assert.equal(await run(old.cdp, () => document.querySelector("#runs th.c-shadow").hidden), false);
  assert.match(await run(old.cdp, () => document.getElementById("tally").textContent), /Historical shadow estimate/);
  assert.equal(await exactOf(old.cdp, "#saved"), realized(PAGE1), "the estimate stays out of the total");
});

test("older records with no Full and Stooped are left out and say so, never as zero", async () => {
  const rows = FIXTURES.uncompared.rows;
  const { cdp, problems, logged, requests } = await open(pages.uncompared);
  await clean(cdp, problems, logged, requests);
  assert.equal(await run(cdp, () => document.getElementById("compare").dataset.state), "none");
  assert.equal(await run(cdp, () => document.getElementById("saved").textContent), "Not measured");
  assert.equal(await run(cdp, () => document.getElementById("cmp-cover").textContent), `${rows.length} older runs left out`);
  assert.equal(await run(cdp, () => document.querySelectorAll("#compare .pair").length), 0);
  assert.equal(await run(cdp, () => document.getElementById("cost").textContent), "Not measured");
  assert.equal(await run(cdp, () => document.getElementById("cost-note").textContent), "no Full and Stooped timings in view");
  assert.equal(await run(cdp, () => document.querySelector(".tally [data-metric='left-runs']").textContent), String(rows.length));
  // With no measured Saved in view, energy and carbon are not estimated, never 0.
  const s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy, s.Carbon], [[null, "Not measured: no Full and Stooped timings in view"],
    [null, "Not estimated: no measured Saved in view"], [null, "Not estimated: no measured Saved in view"]]);
  // Each older record keeps its own figure in its details, apart from the totals.
  await press(cdp, "#rows tr.run .toggle");
  assert.match(await run(cdp, () => document.querySelector("tr.detail .old h4").textContent), /^Older measure, not counted$/);
  await shot(cdp, "history-uncompared");
});

// A run whose comparison holds only commands without both timings (the reporter emits one when none has a pair)
// has no Full and no Stooped to take a difference of. Its commands are counted, but it measured nothing, and
// nothing is not zero: that is for a run whose paired commands all ran.
test("runs with no command that has both timings are not measured: the totals, the cost and the energy say so, never zero, and their commands stay counted", async () => {
  const rows = FIXTURES.noneMeasured.rows;
  assert.ok(rows.length === 2 && rows.every((r) => r.comparison.matched === 0 && r.comparison.unmatched === 3 && r.comparison.without_ms === 0 && r.savings.realized_ms === 0 && r.cost.usd_micros === 0));
  const { cdp, problems, logged, requests } = await open(pages.noneMeasured);
  await clean(cdp, problems, logged, requests);
  // The headline has no figure, bars or meter, says why, and still counts every command that could not be paired.
  assert.deepEqual(await headlineOf(cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in view has both timings", cover: "0 of 6 commands paired",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Stooped timings in view",
  });
  const scope = await scopeOf(cdp);
  assert.ok(scope.endsWith(" 6 commands without both timings are left out of the totals."), scope);
  assert.doesNotMatch(scope, /the rest of each run|Gross:/);
  // The breakdown and the energy say the same, and the energy still names what was left out beside it.
  const tally = await tallyLines(cdp);
  assert.deepEqual([tally.Saved, tally["Estimated cost saved"]], [["Not measured", "no Full and Stooped timings in view"], ["Not measured", "no Full and Stooped timings in view"]]);
  assert.deepEqual(Object.keys(tally).filter((k) => ["Full", "Stooped", "Older runs", "Saved, not priced", "Jobs not launched", "Commands skipped"].includes(k)), []);
  assert.equal(tally["Evidence gaps"][1], "6 untimed commands, 0 unverified and 0 conflicting receipts; only that work is left out");
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [null, "Not measured: no Full and Stooped timings in view; left out: 6 untimed commands"],
    Energy: [null, "Not estimated: no measured Saved in view"],
    Carbon: [null, "Not estimated: no measured Saved in view"],
  });
  // Nothing above the runs reads as a measured zero.
  assert.doesNotMatch(await run(cdp, () => ["top", "worth"].map((id) => document.getElementById(id).textContent).join(" ")), /\b0 s\b|\$0\.00|\b0\s*h\b|\b0\s*kWh\b|\b0\s*g\s*CO2e/);
  // Nor do the breakdowns or the daily chart: every line and every day says it is not measured, and the chart says
  // why it has no Saved to draw, while the attempts behind each line and day stay counted.
  assert.equal(await run(cdp, () => document.getElementById("where-note").textContent),
    "Not measured: no command in view has both timings, so no line has a Saved. Select a name to show only its runs.");
  for (const [id, name] of [["by-source", "Branches"], ["by-workflow", "CI"], ["by-branch", "main"]]) {
    assert.deepEqual(await splitOf(cdp, id), [[name, "2", "Not measured6 untimed, left out"]], id);
  }
  assert.equal(await run(cdp, () => document.querySelector("#plot-days .empty-plot")?.textContent), "Not measured: no command in view has both timings.");
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-days svg").length), 0, "no chart of zero");
  assert.equal(await run(cdp, () => document.getElementById("readout-days").textContent), "");
  assert.deepEqual(await daysOf(cdp), [["1 Dec 2026", "1", "Not measured", "Not measured"], ["2 Dec 2026", "1", "Not measured", "Not measured"]]);
  assert.equal(await run(cdp, () => document.getElementById("readout-runs").textContent),
    "2 run attempts in view, oldest on the left. None is measured, so each is a hollow mark at the base. Select a mark to open it in the run list.");
  assert.doesNotMatch(await run(cdp, () => ["where", "plot-days", "table-days"].map((id) => document.getElementById(id).textContent).join(" ")), /\b0 s\b|\$0\.00|\b0%/);
  // Each run says the same for itself: no figure, no pair, no price, a hollow mark in the chart.
  for (const r of rows) {
    assert.deepEqual(await rowOf(cdp, keyOf(r)), { pair: "Not paired", cost: "Est. cost Not measured", saved: "Not measured", figure: false, note: "3 untimed, left out" }, keyOf(r));
  }
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .m-old").length), rows.length, "a hollow mark for each, where a measured zero draws nothing");
  // Opened, a run shows no zero of its own either, and its commands stay counted.
  await press(cdp, `#rows tr.run[data-key="${keyOf(rows[0])}"] .toggle`);
  const facts = await factsOf(cdp);
  assert.deepEqual([facts.Saved, facts["Estimated cost saved"]], [[["Total saved", "Not measured"]], [["Total", "Not measured"]]]);
  assert.equal(facts.Evidence[0][1], "3", "Commands without both timings");
  assert.match(await run(cdp, () => document.querySelector("tr.detail .cmp-facts").textContent), /Not measured: no command in this attempt has both timings\./);
  await shot(cdp, "history-none-measured");
  // The run's own page says it of the attempt.
  const mine = MIX.unpaired[0];
  const one = await open(pages.windowOneUnmeasured, `${HISTORY}/runs/${mine.run.id}/attempts/1`);
  await clean(one.cdp, one.problems, one.logged, one.requests);
  assert.deepEqual(await headlineOf(one.cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in this attempt has both timings", cover: "0 of 3 commands paired",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Stooped timings in view",
  });
  const own = await factsOf(one.cdp);
  assert.deepEqual([own.Saved, own["Estimated cost saved"]], [[["Total saved", "Not measured"]], [["Total", "Not measured"]]]);
  // Older records beside them are counted as left out, apart from the commands that could not be paired.
  const older = await open(pages.noneMeasuredOlder);
  await clean(older.cdp, older.problems, older.logged, older.requests);
  assert.deepEqual(await run(older.cdp, () => [document.getElementById("saved").textContent, document.getElementById("saved-note").textContent, document.getElementById("cmp-cover").textContent]),
    ["Not measured", "no command in view has both timings", "0 of 6 commands paired; 2 older runs left out"]);
  assert.equal((await sumsOf(older.cdp)).Saved[1], "Not measured: no Full and Stooped timings in view; left out: 2 older runs, 6 untimed commands");
  assert.equal((await tallyLines(older.cdp))["Older runs"][0], "2");
});

test("a measured zero is still zero, alone and beside a run with no paired command, which is not", async () => {
  const zero = MIX.zero;
  assert.deepEqual([zero.comparison.matched, zero.comparison.unmatched, zero.comparison.without_ms === zero.comparison.with_ms, zero.savings.realized_ms], [1, 0, true, 0]);
  const alone = await open(pages.zeroAlone);
  await clean(alone.cdp, alone.problems, alone.logged, alone.requests);
  assert.deepEqual(await headlineOf(alone.cdp), {
    state: "paired", saved: "0 s", word: false, ms: "0", note: "Saved, gross", cover: "1 of 1 command paired",
    meter: true, bars: 1, cost: "$0.00", costNote: "nothing saved in view",
  });
  assert.deepEqual(await sumsOf(alone.cdp), {
    Saved: [`0${NB}h`, "0 s across 1 measured run in view"],
    Energy: [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"],
    Carbon: [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"],
  });
  assert.equal(await run(alone.cdp, () => document.querySelectorAll("#plot-runs .m-old").length), 0, "a measured zero draws no hollow mark");
  assert.deepEqual(await rowOf(alone.cdp, keyOf(zero)), { pair: "Full 5.0 s, Stooped 5.0 s", cost: "Est. cost $0.00", saved: "0 s", figure: true, note: null });
  await press(alone.cdp, `#rows tr.run[data-key="${keyOf(zero)}"] .toggle`);
  const facts = await factsOf(alone.cdp);
  assert.deepEqual([facts.Saved.at(-1), facts["Estimated cost saved"][0]], [["Total saved", "0 s"], ["Total", "$0.00"]]);
  // Beside a run with no paired command the zero is still 0 s, and that run is the one that is not measured.
  const beside = await open(pages.zeroBeside);
  await clean(beside.cdp, beside.problems, beside.logged, beside.requests);
  const head = await headlineOf(beside.cdp);
  assert.deepEqual([head.state, head.saved, head.word, head.ms, head.note, head.cover, head.meter], ["paired", "0 s", false, "0", "Saved, gross", "1 of 4 commands paired", true]);
  assert.deepEqual([head.cost, head.costNote], ["Not measured", "no measured saving to price"], "no saving to price, and commands left out, is not a price of $0.00");
  assert.deepEqual(await sumsOf(beside.cdp), {
    Saved: [`0${NB}h`, "0 s across 1 measured run in view; left out: 3 untimed commands"],
    Energy: [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"],
    Carbon: [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"],
  });
  assert.deepEqual(await rowOf(beside.cdp, keyOf(zero)), { pair: "Full 5.0 s, Stooped 5.0 s", cost: "Est. cost $0.00", saved: "0 s", figure: true, note: null });
  assert.deepEqual(await rowOf(beside.cdp, keyOf(MIX.unpaired[0])), { pair: "Not paired", cost: "Est. cost Not measured", saved: "Not measured", figure: false, note: "3 untimed, left out" });
  assert.equal(await run(beside.cdp, () => document.querySelectorAll("#plot-runs .m-old").length), 1, "a hollow mark for the run that is not measured only");
  // Sorted by Saved, the measured zero stays above the run that is not measured, either way round.
  await press(beside.cdp, "#runs .sort[data-sort='saved']");
  assert.deepEqual(await keysShown(beside.cdp), [keyOf(zero), keyOf(MIX.unpaired[0])]);
  await shot(beside.cdp, "history-zero-beside-unmeasured");
});

test("a comparison with nothing counted in it measures nothing either, and is never a price of $0.00", async () => {
  const [r] = FIXTURES.emptyComparison.rows;
  assert.deepEqual(r.comparison, { without_ms: 0, with_ms: 0, matched: 0, unmatched: 0 });
  assert.equal(r.savings.unknown, 0, "no untimed command to make it not measured: the comparison alone says so");
  const { cdp, problems, logged, requests } = await open(pages.emptyComparison);
  await clean(cdp, problems, logged, requests);
  assert.deepEqual(await headlineOf(cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in view has both timings", cover: "",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Stooped timings in view",
  });
  assert.deepEqual(await rowOf(cdp, keyOf(r)), { pair: "Not paired", cost: "Est. cost Not measured", saved: "Not measured", figure: false, note: null });
  // The line for its workflow in the breakdown says the same, and so does the energy.
  assert.equal(await run(cdp, () => document.querySelector("#by-workflow .c-cost").textContent), "Not measured");
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [null, "Not measured: no Full and Stooped timings in view"],
    Energy: [null, "Not estimated: no measured Saved in view"],
    Carbon: [null, "Not estimated: no measured Saved in view"],
  });
});

test("runs with no paired command beside measured ones add their commands to the pairing line, and nothing to the figures or the count of measured runs", async () => {
  const rows = FIXTURES.windowMixed.rows;
  assert.deepEqual([rows.length, measured(rows).length, compared(rows).length], [7, 4, 6], "two attempts without a pair, one older record");
  const { cdp, problems, logged, requests } = await open(pages.windowMixed);
  await clean(cdp, problems, logged, requests);
  const matched = sumOf(rows, "matched");
  const unmatched = sumOf(rows, "unmatched");
  assert.equal(unmatched, 6, "the two attempts' commands, three each");
  assert.equal((await headlineOf(cdp)).cover, `${fmtN(matched)} of ${fmtN(matched + unmatched)} commands paired; 1 older run left out`);
  assert.equal(await msOf(cdp, "#saved"), realized(rows));
  assert.equal(realized(rows), 110000, "22 s, 33 s, 44 s and 11 s: the four measured attempts");
  assert.equal(await msOf(cdp, "#cmp-full"), sumOf(rows, "without_ms"));
  assert.equal((await sumsOf(cdp)).Saved[1], "1 m 50 s across 4 measured runs in view; left out: 1 older run, 6 untimed commands");
});

test("a tiny priced estimate never reads as $0.00, and a zero estimate is never called free", async () => {
  const tiny = await open(pages.tiny);
  await clean(tiny.cdp, tiny.problems, tiny.logged, tiny.requests);
  assert.equal(TINY.cost.usd_micros, 10);
  assert.equal(await run(tiny.cdp, () => document.getElementById("cost").textContent), "<$0.0001");
  assert.equal(await run(tiny.cdp, () => document.querySelector("#rows tr.run .c-cost .num").textContent), "<$0.0001");
  // So are its energy and carbon: positive, below the smallest figure shown, and never 0.
  const s = await sumsOf(tiny.cdp);
  assert.deepEqual([s.Saved, s.Energy[0], s.Carbon[0]], [[`0.0000833${NB}h`, "300 ms across 1 measured run in view"], `<0.0001${NB}kWh`, `<0.01${NB}g${NB}CO2e`]);
  assert.equal(s.Energy[1], "0.0000833 h × 5.4 W ÷ 1,000");
  const free = await open(pages.free);
  await clean(free.cdp, free.problems, free.logged, free.requests);
  assert.equal(await run(free.cdp, () => document.getElementById("cost").textContent), "$0.00");
  const note = await run(free.cdp, () => document.getElementById("cost-note").textContent);
  assert.equal(note, "rounds to $0, a free rate or under a millionth");
  assert.doesNotMatch(await run(free.cdp, () => document.getElementById("main").innerText), /free GitHub|nothing saved/i);
});

test("commands without both timings stay flagged as evidence gaps, never as a price problem or a whole run left out", async () => {
  const { cdp, problems, logged, requests } = await open(pages.untimed);
  await clean(cdp, problems, logged, requests);
  const n = UNTIMED.length;
  const untimed = untimedOf(UNTIMED);
  assert.ok(UNTIMED.every((r) => r.comparison && r.cost.unpriced_ms === 0 && r.savings.unknown > 0 && r.totals.partial > 0));
  // Every run is still flagged, and named only for what is wrong with it.
  assert.equal(await run(cdp, () => document.getElementById("attention").textContent), String(n));
  assert.equal(await run(cdp, () => document.getElementById("attention-note").textContent), `of ${n} runs: evidence gaps`);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#attention-list li")].map((li) => li.textContent)), [`${n} runs with evidence gaps`]);
  // Every saved minute has a rate, so nothing above the strip mentions a price, and the statement says so.
  assert.equal(await run(cdp, () => document.getElementById("cost-note").textContent), "an estimate at published rates, not a bill");
  assert.doesNotMatch(await run(cdp, () => document.getElementById("top").innerText), /pric/i);
  const tally = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("#tally > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector(".why").textContent])));
  assert.equal(tally["Saved, not priced"], "every saved minute has a rate");
  assert.equal(tally["Evidence gaps"], `${untimed} untimed commands, 0 unverified and 0 conflicting receipts; only that work is left out`);
  // Commands, not skips, and only their own time is left out.
  assert.match(await run(cdp, () => document.getElementById("scope").textContent),
    new RegExp(` ${untimed} commands without both timings are left out of the totals; the rest of each run still counts\\.$`));
  // Each run keeps its Saved and its price; its untimed commands and its partly read job stay two gaps.
  for (const r of UNTIMED) {
    const row = await run(cdp, (k) => {
      const tr = document.querySelector(`#rows tr.run[data-key="${k}"]`);
      return { saved: Number(tr.querySelector(".c-saved .num").title.split(" ms")[0].replace(/,/g, "")), note: tr.querySelector(".gapnote").textContent, gaps: tr.querySelector(".c-gaps").textContent, cost: tr.querySelector(".c-cost .num")?.textContent ?? "" };
    }, keyOf(r));
    assert.deepEqual([row.saved, row.note, row.gaps], [r.savings.realized_ms, `${r.savings.unknown} untimed, left out`, `${r.savings.unknown} untimed · 1 of ${r.totals.jobs} jobs not fully read`]);
    assert.match(row.cost, /^\$0\.0[0-9]+$/);
  }
  // The evidence filter finds every one of them, and the price filter none.
  await setField(cdp, "#f-gaps", true);
  assert.deepEqual((await keysShown(cdp)).sort(), UNTIMED.map(keyOf).sort());
  await setField(cdp, "#f-gaps", false);
  await setField(cdp, "#f-unpriced", true);
  assert.deepEqual(await keysShown(cdp), []);
  await setField(cdp, "#f-unpriced", false);
  // 20 minutes of measured Saved: 1/3 h × 5.4 W is 1.8 Wh, and 0.0018 kWh × 460 g per kWh is 0.828 g.
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [`0.3333${NB}h`, `20 m across ${n} measured runs in view; left out: ${untimed} untimed commands`],
    Energy: [`about${NB}0.0018${NB}kWh`, "0.3333 h × 5.4 W ÷ 1,000"],
    Carbon: [`about${NB}0.83${NB}g${NB}CO2e`, "0.0018 kWh × 460 g CO2e/kWh"],
  });
  const said = await run(cdp, () => `${document.getElementById("main").textContent} ${[...document.querySelectorAll("[title]")].map((x) => x.title).join(" ")}`);
  assert.doesNotMatch(said, /skips? or omissions?|untimed skips?|skips? untimed/i);
  await run(cdp, () => window.scrollTo(0, 0));
  await shot(cdp, "untimed-desktop");
  await shotOf(cdp, "untimed-close-desktop-top", "#top");
  await shotOf(cdp, "untimed-close-desktop-runs", "#ledger");
  // On the narrowest screen, with wide fallback faces, the longer notes still fit.
  const phone = await open(pages.untimed, HISTORY, SMALL);
  await wideFaces(phone.cdp);
  const o = await overflow(phone.cdp);
  assert.ok(o.page <= o.vw, `the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
  assert.deepEqual(o.out, [], "elements leave the screen");
  await clean(phone.cdp, phone.problems, phone.logged, phone.requests);
  await shotOf(phone.cdp, "untimed-close-small-top", "#top");
  await shotOf(phone.cdp, "untimed-close-small-runs", "#ledger");
  await shotOf(phone.cdp, "untimed-close-small-worth", "#worth");
});

test("an empty history says so and draws nothing else", async () => {
  const { cdp, problems, logged, requests } = await open(pages.empty);
  await clean(cdp, problems, logged, requests);
  assert.equal(await run(cdp, () => document.getElementById("scope").textContent), "No run attempts have been published for this repository in the last 90 days.");
  assert.deepEqual(await run(cdp, () => ["figure", "filters", "statement", "overview", "where", "trend", "worth", "ledger", "attempt", "sections"].map((id) => document.getElementById(id).hidden)), [true, true, true, true, true, true, true, true, true, true]);
  assert.equal(await run(cdp, () => document.getElementById("nothing").hidden), false);
  assert.equal(await run(cdp, () => document.querySelector("#nothing a").getAttribute("href")), "https://stoop.build/docs/ci.html#ci-report-action");
  await shot(cdp, "empty");
});

test("a data island outside the record shape shows nothing but the refusal", async () => {
  const broken = mirror(page([{ ...PAGE1[0], job_names: ["build"] }], null));
  const { cdp, problems } = await open(broken);
  assert.deepEqual(problems, []);
  assert.equal(await run(cdp, () => document.getElementById("main").textContent), "This report's data did not match the expected format, so nothing is shown.");
});

for (const [name, view, dark, wide] of [
  ["desktop", DESKTOP, false], ["desktop-dark", DESKTOP, true], ["mobile", MOBILE, false], ["mobile-dark", MOBILE, true], ["small", SMALL, false],
  ["small-wide-faces", SMALL, false, true], ["mobile-wide-faces", MOBILE, true, true],
]) {
  test(`the ${name} layout keeps everything inside the screen and readable`, async () => {
    const { cdp, problems, logged, requests } = await open(pages.history, HISTORY, view, { dark });
    if (wide) await wideFaces(cdp);
    await press(cdp, `#rows tr.run[data-key="${keyOf(ALL[100])}"] .toggle`);
    const o = await overflow(cdp);
    assert.ok(o.page <= o.vw, `the page scrolls sideways: ${o.page} > ${o.vw}; past the edge: ${o.out.join("; ") || "nothing outside the boxes that scroll on purpose"}`);
    assert.deepEqual(o.out, [], "elements leave the screen");
    const m = await run(cdp, () => {
      const px = (el) => parseFloat(getComputedStyle(el).fontSize);
      const small = [...document.querySelectorAll("main *, header *")].filter((el) => el.childElementCount === 0 && el.textContent.trim() && el.getClientRects().length && !el.closest("svg, .vh, thead, .skip")).map((el) => [px(el), el.className, el.textContent.slice(0, 20)]).filter(([size]) => size < 12);
      const controls = [...document.querySelectorAll("button, select, input:not([type=checkbox])")].filter((el) => el.getClientRects().length && !el.closest("thead"));
      const clipped = [...document.querySelectorAll("h1, .big, .amt, .res, .toggle, .lede, .scope, .covers, .window p, .why")].filter((el) => el.getClientRects().length && el.scrollWidth > el.clientWidth + 1).map((el) => el.className || el.tagName);
      return {
        body: px(document.body), small, clipped,
        short: controls.map((el) => [el.id || el.className, Math.round(el.getBoundingClientRect().height)]).filter(([, hgt]) => hgt < 40),
        grid: getComputedStyle(document.querySelector("#rows tr.run")).display,
        charts: [...document.querySelectorAll(".chart")].map((c) => Math.round(c.getBoundingClientRect().top)),
      };
    });
    assert.ok(m.body >= 16, `body text is ${m.body}px`);
    assert.deepEqual(m.small, [], "text below 12px");
    assert.deepEqual(m.clipped, [], "text cut off by its box");
    if (view.mobile) {
      assert.deepEqual(m.short, [], "controls shorter than 40px");
      assert.equal(m.grid, "grid", "ledger rows set as statement lines");
    } else {
      assert.equal(m.charts[0], m.charts[1], "the two charts sit side by side");
    }
    await clean(cdp, problems, logged, requests);
    await shot(cdp, `history-${name}`);
    await shotOf(cdp, `worth-close-${name}`, "#worth");
  });
}

// ---------- the README badge, as a CI report read it
// The badge's value in the page's words: the same steps and the same numbers, with the page's spacing and digit
// grouping, and "net" where the badge names its 30 days.
function pageWords(value) {
  const v = value.replace(/, 30d$/, "");
  if (v === "no net saving") return v;
  if (v === "under 1m saved") return "under 1 minute saved, net";
  const m = /^(?:([0-9]+)h)?(?: ?([0-9]+)m)? saved$/.exec(v);
  assert.ok(m && (m[1] || m[2]), `the badge drew ${value}`);
  return `${[m[1] ? `${fmtN(Number(m[1]))} h` : null, m[2] ? `${m[2]} m` : null].filter(Boolean).join(" ")} saved, net`;
}
const readingOf = (cdp) => run(cdp, () => {
  const s = document.getElementById("reading-saved");
  return s ? { text: s.textContent, ms: s.dataset.ms, title: s.title } : null;
});

test("the README badge reading says what the badge says, in the badge's own steps", async () => {
  // Every case the badge's own tests draw, read back from the golden SVG: the page says the same figure.
  assert.ok(BADGE_CASES.length >= 9 && BADGE_CASES.some((c) => c.ms === 0) && BADGE_CASES.some((c) => c.ms < 0), "the badge's cases include zero and below");
  for (const c of BADGE_CASES) {
    const { cdp, problems } = await open(pages[`badge-${c.name}`]);
    assert.deepEqual(await readingOf(cdp), { text: pageWords(c.value), ms: String(c.ms), title: `${fmtN(c.ms)} ms` }, `${c.name}: the badge drew ${c.value}`);
    assert.deepEqual(problems, [], c.name);
  }
  // The steps at their edges and at the ends of the safe range: rounded down to whole minutes, never up.
  for (const [ms, words] of Object.entries(READING_EDGES)) {
    const { cdp, problems } = await open(pages[`reading${ms}`]);
    assert.deepEqual(await readingOf(cdp), { text: words, ms, title: `${fmtN(Number(ms))} ms` }, ms);
    assert.deepEqual(problems, [], ms);
  }
  // A reading of exactly zero and one below it are no saving: a reading, never a figure left blank.
  const zero = await open(pages.readingZero);
  await clean(zero.cdp, zero.problems, zero.logged, zero.requests);
  assert.deepEqual(await readingLines(zero.cdp), [
    "README badge, read by a CI report on 20 Dec 2026, 11:58 UTC: no net saving, across 340 CI jobs from 21 Nov to 20 Dec 2026.", READING_SCOPE,
  ]);
  assert.deepEqual(await readingOf(zero.cdp), { text: "no net saving", ms: "0", title: "0 ms" });
  const below = await open(pages.readingNegative);
  assert.deepEqual(await readingOf(below.cdp), { text: "no net saving", ms: "-300", title: "-300 ms" });
  // The gross figures beside it are the same as with no reading at all.
  assert.equal(await exactOf(below.cdp, "#saved"), realized(FIXTURES.readingNegative.rows));
  await shotOf(zero.cdp, "reading-zero", "#top");
});

test("the reading is the whole repository's newest, apart from the gross figures, whatever the filters", async () => {
  const rows = FIXTURES.readingSaved.rows;
  assert.equal(rows.filter((r) => r.badge_snapshot).length, 1);
  const { cdp, problems, logged, requests } = await open(pages.readingSaved);
  await clean(cdp, problems, logged, requests);
  const lines = ["README badge, read by a CI report on 20 Dec 2026, 11:58 UTC: 1 h 12 m saved, net, across 340 CI jobs from 21 Nov to 20 Dec 2026.", READING_SCOPE];
  assert.deepEqual(await readingLines(cdp), lines);
  assert.equal(await msOf(cdp, "#reading-saved"), 4321000);
  assert.equal(await exactOf(cdp, "#reading-saved"), 4321000);
  // The gross figures are as they were, and the 30 day line stays gross: the reading under it says how it differs,
  // so the line no longer repeats that the badge is a different measurement.
  assert.equal(await exactOf(cdp, "#saved"), realized(rows));
  assert.equal(await run(cdp, () => document.getElementById("saved-note").textContent), "Saved, gross");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}55 s saved, gross, from 2 of 5 run attempts; 3 have no command with both timings and are left out. ${NO_FILTERS}`]);
  // Only the reading says net, and it names no run, link or handle of its own.
  assert.match(await run(cdp, () => document.getElementById("reading").textContent), NET);
  assert.doesNotMatch(await wordsOf(cdp, "#reading"), NET);
  assert.equal(await run(cdp, () => document.querySelectorAll("#reading a, #reading button, #reading [tabindex]").length), 0);
  assert.doesNotMatch(await run(cdp, () => document.getElementById("reading").textContent), new RegExp(`${READ.run.id}|https?:|/`));
  // The filters change the gross figures and never the reading, even when nothing matches them.
  await setField(cdp, "#f-source", "merge_queue");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}no run attempt matches the filters. Filters: Merge queue.`]);
  assert.deepEqual(await readingLines(cdp), lines);
  await setField(cdp, "#f-source", "all");
  await setField(cdp, "#f-gaps", true);
  assert.ok(!(await keysShown(cdp)).includes(keyOf(READ)), "the attempt that carries the reading is filtered out");
  assert.deepEqual(await readingLines(cdp), lines);
  assert.equal(await msOf(cdp, "#reading-saved"), 4321000);
  await shotOf(cdp, "reading-saved", "#top");
  // Three readings on one page: the newest is shown alone, never added to the others.
  const three = await open(pages.readingNewest);
  assert.deepEqual(await readingLines(three.cdp), [
    "README badge, read by a CI report on 20 Dec 2026, 11:00 UTC: 2 h 5 m saved, net, across 412 CI jobs from 21 Nov to 20 Dec 2026.", READING_SCOPE,
  ]);
  assert.equal(await msOf(three.cdp, "#reading-saved"), 7559999);
  // A run's own page shows none, whatever its attempt carries.
  const own = await open(pages.readingRun, `${HISTORY}/runs/${READ.run.id}/attempts/1`);
  assert.equal(await run(own.cdp, () => document.getElementById("reading").hidden), true);
  assert.deepEqual(await readingLines(own.cdp), []);
  assert.doesNotMatch(await wordsOf(own.cdp), NET);
});

test("the newest reading wins across pages, whichever page carries it, and focus stays where it was", async () => {
  const answer = (request) => (readingIndex(request.url) >= 1 ? json(readingPage(readingIndex(request.url))) : null);
  const { cdp, problems, logged, requests } = await open(pages.readingPaged, HISTORY, DESKTOP, { answer, hold: true });
  // The first page's reading is ten days old, so its 30 days end ten days ago, and an older page may hold a newer one.
  assert.deepEqual(await readingLines(cdp), [
    "README badge, read by a CI report on 10 Dec 2026, 12:00 UTC: 10 m saved, net, across 120 CI jobs from 11 Nov to 10 Dec 2026.",
    `${READING_SCOPE} Older run attempts are not loaded yet, and they may hold a newer one.`,
  ]);
  await run(cdp, () => {
    const a = document.querySelector("#by-source a.drill");
    a.focus();
    window.__was = a;
  });
  await run(cdp, () => window.__release());
  await oldestReached(cdp);
  await quiet();
  // The second page's attempt started earlier and its report was read later: its reading is the newest, and it
  // stays the newest once the last page brings an older one.
  assert.deepEqual(await readingLines(cdp), [
    "README badge, read by a CI report on 20 Dec 2026, 11:50 UTC: 2 h 5 m saved, net, across 412 CI jobs from 21 Nov to 20 Dec 2026.", READING_SCOPE,
  ]);
  assert.equal(await msOf(cdp, "#reading-saved"), 7559999, "the newest reading alone, never a sum");
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}1 m 10 s saved, gross, from 5 run attempts. ${NO_FILTERS}`]);
  const now = await focusNow(cdp);
  assert.deepEqual([now.tag, now.href, now.home, now.oldNodeStillDrawn], ["a", "#ledger?source=branch", "by-source", false], "focus stayed on the line it was on");
  // One request at a time, for the two older pages and nothing else.
  const flight = await flightOf(cdp);
  assert.deepEqual([flight.asked, flight.most], [[`${PATH}/data.json?before=r1`, `${PATH}/data.json?before=r2`], 1]);
  assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr.run").length), 5);
  await clean(cdp, problems, logged, requests);
});

test("an interrupted load keeps the reading it has, and says in plain words why a newer one may be missing", async () => {
  const kept = "README badge, read by a CI report on 10 Dec 2026, 12:00 UTC: 10 m saved, net, across 120 CI jobs from 11 Nov to 10 Dec 2026.";
  const newer = READING_CHAIN[1].find((r) => r.badge_snapshot);
  const handled = { ...newer, badge_snapshot: { ...newer.badge_snapshot, handle: "h-private" } };
  for (const [what, reply, caveat] of [
    ["a server error", plain(503, "unavailable"), "Older run attempts did not load, and they may hold a newer one."],
    ["a lost connection", null, "Older run attempts did not load, and they may hold a newer one."],
    ["a newer reading outside the shape", json(page([handled], "r2")), "Older run attempts did not load, and they may hold a newer one."],
    ["a lost sign-in", plain(401, "Unauthorized"), "Your session ended before older run attempts loaded, and they may hold a newer one."],
    ["a refused cursor", plain(400, "Bad Request"), "The report could not continue to older run attempts, and they may hold a newer one."],
  ]) {
    const state = { fail: true };
    const answer = (request) => {
      const i = readingIndex(request.url);
      if (i < 1) return null;
      return i === 1 && state.fail ? reply : json(readingPage(i));
    };
    const { cdp, problems } = await open(pages.readingPaged, HISTORY, DESKTOP, { answer });
    await until(cdp, (c) => document.getElementById("reading").textContent.endsWith(c), caveat);
    assert.deepEqual(await readingLines(cdp), [kept, `${READING_SCOPE} ${caveat}`], what);
    assert.equal(await msOf(cdp, "#reading-saved"), 600000, `${what}: the reading held stays`);
    assert.doesNotMatch(await wordsOf(cdp), /h-private/, `${what}: nothing of the refused page is shown`);
    assert.deepEqual(problems, [], what);
    // A failure that may pass keeps the cursor, and the button that tries again brings the newer reading in.
    if (what === "a server error") {
      state.fail = false;
      await press(cdp, "#coverage button");
      await oldestReached(cdp);
      await quiet();
      assert.deepEqual(await readingLines(cdp), [
        "README badge, read by a CI report on 20 Dec 2026, 11:50 UTC: 2 h 5 m saved, net, across 412 CI jobs from 21 Nov to 20 Dec 2026.", READING_SCOPE,
      ]);
    }
  }
  // Loading on its own stops after 25 older pages, and the reading says that is why one may be missing.
  const endless = (request) => {
    const m = /\/data\.json\?before=e([0-9]+)$/.exec(request.url);
    return m ? json(endlessPage(Number(m[1]))) : null;
  };
  const capped = await open(pages.readingEndless, HISTORY, DESKTOP, { answer: endless });
  await until(capped.cdp, () => /Loading stopped by itself after 25 older pages/.test(document.getElementById("reading").textContent));
  assert.deepEqual(await readingLines(capped.cdp), [
    "README badge, read by a CI report on 20 Dec 2026, 11:59 UTC: 2 m saved, net, across 340 CI jobs from 21 Nov to 20 Dec 2026.",
    `${READING_SCOPE} Loading stopped by itself after 25 older pages, and the attempts not loaded may hold a newer one.`,
  ]);
  assert.deepEqual(capped.problems, []);
});

test("a badge reading outside the service's closed shape is refused, as the service refuses it", async () => {
  // Every shape collector/internal/hosted/schema_test.go refuses, on an attempt that is otherwise sound: the page
  // draws nothing but its refusal. A repeated key is not here: JSON.parse keeps the last one, so the page cannot
  // see it, and the service refuses such a record before it is stored.
  const refused = {
    null: null, array: [], "a number": 7,
    "missing time": { jobs: 1, net_saved_ms: 0 }, "missing jobs": { as_of: 1, net_saved_ms: 0 }, "missing figure": { as_of: 1, jobs: 1 },
    "null figure": { as_of: 1, jobs: 1, net_saved_ms: null }, "alternate case": { as_of: 1, Jobs: 1, net_saved_ms: 0 },
    "unknown field": { as_of: 1, jobs: 1, net_saved_ms: 0, handle: "private" }, "string time": { as_of: "1", jobs: 1, net_saved_ms: 0 },
    "boolean jobs": { as_of: 1, jobs: true, net_saved_ms: 0 }, "fractional figure": { as_of: 1, jobs: 1, net_saved_ms: -0.5 },
    "string figure": { as_of: 1, jobs: 1, net_saved_ms: "-300" }, "zero time": { as_of: 0, jobs: 1, net_saved_ms: 0 },
    "time past the year 9999": { as_of: 253402300800, jobs: 1, net_saved_ms: 0 }, "zero jobs": { as_of: 1, jobs: 0, net_saved_ms: 0 },
    "unsafe jobs": { as_of: 1, jobs: 9007199254740992, net_saved_ms: 0 }, "unsafe figure": { as_of: 1, jobs: 1, net_saved_ms: 9007199254740992 },
    "unsafe loss": { as_of: 1, jobs: 1, net_saved_ms: -9007199254740992 }, "least int64": { as_of: 1, jobs: 1, net_saved_ms: -9223372036854775808 },
  };
  const REFUSAL = "This report's data did not match the expected format, so nothing is shown.";
  for (const [name, reading] of Object.entries(refused)) {
    const { cdp, problems } = await open(mirror(windowPage({ ...MIX.paired[0], badge_snapshot: reading }, MIX.paired[1])));
    assert.deepEqual(problems, [], name);
    assert.equal(await run(cdp, () => document.getElementById("main").textContent), REFUSAL, name);
  }
  // A version 1 record never carries one.
  const old = await open(mirror(windowPage({ ...MIX.older, badge_snapshot: { as_of: 1, jobs: 1, net_saved_ms: 0 } })));
  assert.equal(await run(old.cdp, () => document.getElementById("main").textContent), REFUSAL);
  // The same attempts with a reading at the service's own bounds are drawn, so each refusal above is the shape's.
  for (const reading of [{ as_of: 1, jobs: 1, net_saved_ms: 0 }, { as_of: 253402300799, jobs: Number.MAX_SAFE_INTEGER, net_saved_ms: -Number.MAX_SAFE_INTEGER }]) {
    const { cdp, problems } = await open(mirror(windowPage({ ...MIX.paired[0], badge_snapshot: reading }, MIX.paired[1])));
    assert.deepEqual(problems, []);
    assert.deepEqual(await readingOf(cdp), { text: "no net saving", ms: String(reading.net_saved_ms), title: `${fmtN(reading.net_saved_ms)} ms` });
  }
});

test("a breakdown line or a day whose runs measured nothing says so, beside lines and days that did", async () => {
  const { cdp, problems, logged, requests } = await open(pages.whereMixed);
  await clean(cdp, problems, logged, requests);
  assert.equal(await run(cdp, () => document.getElementById("where-note").textContent), "Select a name to show only its runs.");
  // Lines with nothing measured say Not measured, keep their attempts counted, and sort below every measured line.
  const workflows = await splitOf(cdp, "by-workflow");
  assert.deepEqual(workflows.map((l) => l[0]), ["CI", "Release"]);
  assert.match(workflows[0][3], /^55 s 100%/);
  assert.deepEqual(workflows[1], ["Release", "1", "Not measured3 untimed, left out"]);
  const sources = await splitOf(cdp, "by-source");
  assert.deepEqual(sources.map((l) => l[0]), ["Branches", "Pull requests"]);
  assert.deepEqual(sources[1].slice(1), ["2", "Not measured6 untimed, left out"]);
  assert.deepEqual((await splitOf(cdp, "by-pr")).map((l) => l.slice(1)), [["2", "Not measured6 untimed, left out"]]);
  // Such a line has neither a cost nor a Saved, and says so once, in one cell under both; a measured line keeps both.
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#by-workflow tbody tr")].map((tr) => [...tr.children].map((c) => c.colSpan))), [[1, 1, 1, 1], [1, 1, 2]]);
  // A day with nothing measured, and the days before anything was, are not measured; a measured zero is 0 s.
  assert.deepEqual(await daysOf(cdp), [
    ["23 Nov 2026", "1", "Not measured", "Not measured"], ["26 Nov 2026", "1", "22 s", "22 s"], ["28 Nov 2026", "1", "0 s", "22 s"],
    ["3 Dec 2026", "2", "Not measured", "22 s"], ["11 Dec 2026", "1", "33 s", "55 s"],
  ]);
  assert.equal(await run(cdp, () => document.getElementById("readout-runs").textContent),
    "6 run attempts in view, oldest on the left. A hollow mark at the base is a run not measured. Select a bar to open it in the run list.");
  // The chart's readout says the same, at the days a reader points to.
  const rows = FIXTURES.whereMixed.rows;
  const [lo] = dayRange(rows);
  const point = async (day) => (await hoverDay(cdp, rows, lo + day)).readout;
  assert.equal(await point(0), "By the end of 23 Nov 2026: nothing measured yet. That day: 1 run attempt, none measured.");
  assert.equal(await point(5), "By the end of 28 Nov 2026: 22 s saved (0 s not launched, 22 s skipped). That day: 1 run attempt, 0 s saved.");
  assert.equal(await point(10), "By the end of 3 Dec 2026: 22 s saved (0 s not launched, 22 s skipped). That day: 2 run attempts, none measured.");
  // An opened run of the pull request says the same of its pull request.
  await press(cdp, `#rows tr.run[data-key="${keyOf(WHERE.pr[0])}"] .toggle`);
  assert.equal(await run(cdp, () => document.querySelector("tr.detail .related p").textContent),
    "Pull request #901 has 2 run attempts loaded, none of them measured. Show only pull request #901");
  // A pull request with some attempts measured says its Saved is theirs alone.
  const prs = Map.groupBy(PAGE1.filter((r) => r.run.pr_number !== null), (r) => r.run.pr_number);
  const partly = [...prs.values()].find((rows) => rows.length > 1 && measured(rows).length && measured(rows).length < rows.length);
  assert.ok(partly, "the fixtures hold a pull request with some attempts measured and some not");
  const history = await open(pages.history);
  await press(history.cdp, `#rows tr.run[data-key="${keyOf(partly[0])}"] .toggle`);
  assert.match(await run(history.cdp, () => document.querySelector("tr.detail .related p").textContent),
    new RegExp(`^Pull request #${partly[0].run.pr_number} has ${partly.length} run attempts loaded, .+ saved between the ${measured(partly).length} measured\\. `));
  // The lines a breakdown leaves out say what they hold: here some measured less, and some measured nothing.
  const shownPrs = (await splitOf(history.cdp, "by-pr")).map(([name]) => Number(name.match(/#(\d+)/)[1]));
  const hiddenPrs = [...prs.keys()].filter((n) => !shownPrs.includes(n));
  assert.ok(hiddenPrs.some((n) => !measured(prs.get(n)).length) && hiddenPrs.some((n) => measured(prs.get(n)).length), "both kinds are left out");
  assert.equal(await run(history.cdp, () => document.querySelector("#by-pr .more-note").textContent), `${hiddenPrs.length} more in view, with less saved or none measured.`);
  // On a 320 px screen with wide fallback faces, breakdowns with lines that measured nothing fit.
  for (const name of ["whereMixed", "noneMeasured"]) {
    const small = await open(pages[name], HISTORY, SMALL);
    await wideFaces(small.cdp);
    const o = await overflow(small.cdp);
    assert.ok(o.page <= o.vw, `${name}: the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
    assert.deepEqual(o.out, [], `${name}: elements leave the screen`);
    await shotOf(small.cdp, `where-small-${name}`, "#where");
  }
  await shotOf(cdp, "where-mixed", "#where");
  await shotOf(cdp, "trend-mixed", "#trend");
});

// One key, pressed and released on whatever has focus, as a keyboard does.
async function key(cdp, name) {
  const code = { Enter: ["Enter", 13, "\r"], " ": ["Space", 32, " "] }[name];
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: code[0], windowsVirtualKeyCode: code[1], text: code[2] });
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: code[0], windowsVirtualKeyCode: code[1] });
  await settle(cdp);
}
// The daily figures, opened from the keyboard: the summary takes focus and Enter opens it.
async function dailyFiguresByKeyboard(cdp) {
  await run(cdp, () => document.querySelector("#chart-days details.data summary").focus());
  assert.equal(await run(cdp, () => document.activeElement.matches("#chart-days details.data summary")), true, "the daily figures take focus");
  await key(cdp, "Enter");
  assert.equal(await run(cdp, () => document.querySelector("#chart-days details.data").open), true, "Enter opens the daily figures");
  return daysOf(cdp);
}
const near = (a, b) => Math.abs(a - b) <= 0.051;

// Saved to date is drawn from the first day with a measured run: before it there is no Saved, which is not a Saved of
// zero, and a measured zero is drawn as zero. A historical shadow estimate is a series of its own, so older records
// that hold one draw it whether or not anything was measured.
test("the daily chart draws Saved from the first measured day, keeps a shadow line of its own, and marks only what was measured", async () => {
  // Older records only, one of them holding a shadow estimate: the shadow line alone, no Saved shapes, no point where a
  // reader points, and a readout that says Saved is not measured.
  const old = FIXTURES.uncompared.rows;
  assert.ok(old.every((r) => r.v === 1) && projectedOf(old) === 195340, "older records only, with a shadow estimate");
  const one = await open(pages.uncompared);
  await clean(one.cdp, one.problems, one.logged, one.requests);
  const resting = "From 29 Nov to 29 Dec 2026: Saved is not measured, as these records carry no Full and Stooped timings. Historical shadow estimate 3 m 15 s, not added.";
  let chart = await dayChart(one.cdp);
  assert.deepEqual([chart.note, chart.saved, chart.shadow.length, chart.readout, chart.role, chart.label], [null, {}, 1, resting, "img", `Saved to date, by UTC day. ${resting}`]);
  // The line starts on the first day at zero, as the records before the estimate hold none, and rises on its own day.
  const [lo] = dayRange(old);
  const shadowDay = utcDay(old.find((r) => r.savings.projected_ms).run.started_at);
  const line = chart.shadow[0];
  assert.ok(near(line[0][0], dayX(chart, old, lo)) && near(line[0][1], chart.base), `the shadow line starts at zero on the first day: ${line[0]}`);
  assert.ok(near(yAt(line, dayX(chart, old, shadowDay)), chart.base), "still zero when its day starts");
  const risen = yAt(line, dayX(chart, old, shadowDay + 1));
  assert.ok(risen < chart.base - 10 && near(line.at(-1)[1], risen), `it rises on its day and stays: ${risen} against ${chart.base}`);
  let at = await hoverDay(one.cdp, old, shadowDay);
  assert.deepEqual([at.guide, at.dot, at.readout], ["visible", "hidden", "By the end of 21 Dec 2026: nothing measured yet; historical shadow estimate 3 m 15 s. That day: 1 run attempt, none measured."]);
  assert.ok(near(at.guideX, dayX(chart, old, shadowDay + 1)), "the guide marks the end of the day pointed at");
  at = await hoverDay(one.cdp, old, lo + 1);
  assert.deepEqual([at.dot, at.readout], ["hidden", "By the end of 30 Nov 2026: nothing measured yet; historical shadow estimate 0 s. No run attempts that day."]);
  await shotOf(one.cdp, "trend-shadow-only", "#chart-days");
  // The pointer leaving puts the resting readout back.
  await leaveChart(one.cdp);
  assert.deepEqual(await run(one.cdp, () => ["guide", "dot"].map((c) => document.querySelector(`#plot-days .${c}`).getAttribute("visibility"))), ["hidden", "hidden"]);
  assert.equal(await run(one.cdp, () => document.getElementById("readout-days").textContent), resting);
  // The keyboard reaches the same figures through the daily table: each day not measured, and the estimate on its day.
  const oldDays = await dailyFiguresByKeyboard(one.cdp);
  assert.equal(oldDays.length, old.length);
  assert.deepEqual(oldDays.filter((cells) => cells[2] !== "Not measured" || cells[3] !== "Not measured"), []);
  assert.deepEqual(oldDays.find(([day]) => day === "21 Dec 2026"), ["21 Dec 2026", "1", "Not measured", "Not measured", "3 m 15 s"]);

  // Three days before the first measured run: Saved starts at that day, from zero, and nothing is drawn before it.
  const mixed = FIXTURES.whereMixed.rows;
  const two = await open(pages.whereMixed);
  await clean(two.cdp, two.problems, two.logged, two.requests);
  chart = await dayChart(two.cdp);
  const [mlo] = dayRange(mixed);
  const firstMeasured = Math.min(...measured(mixed).map((r) => utcDay(r.run.started_at)));
  assert.equal(firstMeasured, mlo + 3);
  assert.deepEqual([Object.keys(chart.saved).sort(), chart.shadow.length], [["a-planner", "a-post"], 0]);
  for (const [name, shape] of Object.entries(chart.saved)) {
    assert.ok(near(Math.min(...shape.map(([x]) => x)), dayX(chart, mixed, firstMeasured)), `${name} begins at the first measured day`);
    assert.ok(near(shape[0][0], dayX(chart, mixed, firstMeasured)) && near(shape[0][1], chart.base), `${name} begins from zero: ${shape[0]}`);
  }
  assert.equal(chart.readout, "From 23 Nov to 11 Dec 2026: 55 s saved, 0 s in jobs not launched and 55 s in skipped commands.");
  // Pointing before it: the guide, no point, and nothing measured yet, whether the day had attempts or none.
  for (const [day, words] of [[mlo, "That day: 1 run attempt, none measured."], [mlo + 1, "No run attempts that day."]]) {
    at = await hoverDay(two.cdp, mixed, day);
    assert.deepEqual([at.guide, at.dot], ["visible", "hidden"], `day ${day - mlo}`);
    assert.match(at.readout, new RegExp(`: nothing measured yet\\. ${escapeRe(words)}$`));
  }
  // From it on, the point sits on Saved to date: on its first day, on a measured zero day, and on a day after it with
  // nothing measured.
  const post = chart.saved["a-post"];
  for (const day of [firstMeasured, firstMeasured + 2, firstMeasured + 7]) {
    at = await hoverDay(two.cdp, mixed, day);
    const end = dayX(chart, mixed, day + 1);
    assert.deepEqual([at.guide, at.dot], ["visible", "visible"], `day ${day - mlo}`);
    assert.ok(near(at.cx, end) && near(at.cy, yAt(post, end)) && at.cy < chart.base - 10, `day ${day - mlo}: the point ${at.cx},${at.cy} is on Saved to date`);
  }
  await shotOf(two.cdp, "trend-late-start", "#chart-days");

  // A measured zero is a point on the zero line, on its own day and on a later day with nothing measured.
  const zeroRows = FIXTURES.zeroBeside.rows;
  const zero = await open(pages.zeroBeside);
  await clean(zero.cdp, zero.problems, zero.logged, zero.requests);
  chart = await dayChart(zero.cdp);
  const [zlo, zhi] = dayRange(zeroRows);
  assert.equal(chart.readout, "From 28 Nov to 1 Dec 2026: 0 s saved, 0 s in jobs not launched and 0 s in skipped commands.");
  for (const [day, words] of [[zlo, "0 s saved (0 s not launched, 0 s skipped). That day: 1 run attempt, 0 s saved."], [zhi, "0 s saved (0 s not launched, 0 s skipped). That day: 1 run attempt, none measured."]]) {
    at = await hoverDay(zero.cdp, zeroRows, day);
    assert.deepEqual([at.dot, at.cy], ["visible", chart.base], `day ${day - zlo}: a measured zero is on the zero line`);
    assert.ok(at.readout.endsWith(words), at.readout);
  }
  assert.deepEqual(await dailyFiguresByKeyboard(zero.cdp), [["28 Nov 2026", "1", "0 s", "0 s"], ["1 Dec 2026", "1", "Not measured", "0 s"]]);
  await shotOf(zero.cdp, "trend-measured-zero", "#chart-days");

  // A day before the first measured run beside a shadow estimate: Saved starts a day in, the shadow line on the first day.
  const reserved = FIXTURES.reserved.rows;
  const three = await open(pages.reserved, RESERVED);
  await clean(three.cdp, three.problems, three.logged, three.requests);
  chart = await dayChart(three.cdp);
  const [rlo] = dayRange(reserved);
  assert.equal(Math.min(...measured(reserved).map((r) => utcDay(r.run.started_at))), rlo + 1);
  for (const shape of Object.values(chart.saved)) assert.ok(near(Math.min(...shape.map(([x]) => x)), dayX(chart, reserved, rlo + 1)));
  assert.ok(near(chart.shadow[0][0][0], dayX(chart, reserved, rlo)) && near(chart.shadow[0][0][1], chart.base), "the shadow line starts on the first day");
  assert.match(chart.readout, / Historical shadow estimate 2 m 28 s, not added\.$/);
  at = await hoverDay(three.cdp, reserved, rlo);
  assert.deepEqual([at.dot, at.readout], ["hidden", "By the end of 25 Dec 2026: nothing measured yet; historical shadow estimate 0 s. That day: 2 run attempts, none measured."]);
  await shotOf(three.cdp, "trend-late-start-shadow", "#chart-days");

  // Measured from the first day, Saved is drawn from the first day, as it always was.
  const history = await open(pages.history);
  chart = await dayChart(history.cdp);
  for (const shape of Object.values(chart.saved)) assert.ok(near(Math.min(...shape.map(([x]) => x)), chart.hit.x));

  // On a 320 px screen with wide fallback faces the shadow line is drawn and its longer readout fits.
  const small = await open(pages.uncompared, HISTORY, SMALL);
  await wideFaces(small.cdp);
  chart = await dayChart(small.cdp);
  assert.deepEqual([chart.shadow.length, chart.saved, chart.readout], [1, {}, resting]);
  at = await hoverDay(small.cdp, old, shadowDay);
  assert.deepEqual([at.guide, at.dot], ["visible", "hidden"]);
  assert.deepEqual(await spill(small.cdp, "#readout-days"), [], "the readout leaves its box");
  const o = await overflow(small.cdp);
  assert.ok(o.page <= o.vw, `the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
  assert.deepEqual(o.out, [], "elements leave the screen");
  await clean(small.cdp, small.problems, small.logged, small.requests);
  await shotOf(small.cdp, "trend-shadow-only-small", "#chart-days");
});

test("the reading and its reasons fit a 320 px screen", async () => {
  for (const [name, dark] of [["readingPaged", false], ["readingSaved", false], ["readingPaged", true]]) {
    const { cdp, problems, logged, requests } = await open(pages[name], HISTORY, SMALL, { dark });
    await wideFaces(cdp);
    assert.equal((await readingLines(cdp)).length, 2, name);
    assert.deepEqual(await spill(cdp, "#reading p, #scope, #window p"), [], `${name}: text leaves its box`);
    const o = await overflow(cdp);
    assert.ok(o.page <= o.vw, `${name}: the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
    assert.deepEqual(o.out, [], `${name}: elements leave the screen`);
    assert.equal(await run(cdp, () => [...document.querySelectorAll("#reading, #reading *")].filter((el) => parseFloat(getComputedStyle(el).fontSize) < 12).length), 0, `${name}: text below 12px`);
    assert.equal(await run(cdp, () => document.getElementById("top").scrollWidth <= document.getElementById("top").clientWidth), true, `${name}: the band cuts something off`);
    await clean(cdp, problems, logged, requests);
    await shotOf(cdp, `reading-small-${name}${dark ? "-dark" : ""}`, "#top");
  }
  const wide = await open(pages.readingPaged, HISTORY, DESKTOP, { dark: true });
  await shotOf(wide.cdp, "reading-desktop-dark", "#top");
});
