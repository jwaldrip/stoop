// The hosted reports dashboard (collector/internal/hosted/dashboard.*) in an isolated headless Chrome.
// Pages come from the Go presenter itself when a Go toolchain that can build the collector is on
// PATH, offline; otherwise from a mirror of its token assembly, and when Go is present the two are
// compared. Each page is served from inside the browser with its own Content-Security-Policy, and
// every other request is answered here or refused, so a load from the network fails the test.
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
};
const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
// Saved counts only measured records, version 2 with Full and Stooped; older records are left out.
const realized = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.savings.realized_ms : 0), 0);
const costMicros = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.cost.usd_micros : 0), 0);
const unpricedMs = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.cost.unpriced_ms : 0), 0);
const fmtN = (n) => new Intl.NumberFormat("en-US").format(n);
const compared = (rows) => rows.filter((r) => r.comparison);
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

async function open({ html, csp }, url = HISTORY, view = DESKTOP, { dark = false, answer = () => null } = {}) {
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
  const outside = requests.filter((r) => !allowed.some((a) => r.url.startsWith(a)) && r.url !== requests[0].url);
  assert.deepEqual(outside.map((r) => r.url), [], "the page asked for something it should not");
}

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

test("the history page draws its totals under its own policy, asking for nothing", async () => {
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

test("older pages load through data.json and each attempt counts once", async () => {
  const asked = [];
  const answer = (request) => {
    asked.push(request);
    if (request.url === `${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`) {
      return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(page(PAGE2, null)) };
    }
    return null;
  };
  const { cdp, problems, logged, requests } = await open(pages.history, HISTORY, DESKTOP, { answer });
  await press(cdp, "#coverage button");
  await until(cdp, () => document.querySelectorAll("#rows tr.run").length === 124);
  const everything = unique([...PAGE1, ...PAGE2]);
  assert.equal(everything.length, 124);
  assert.equal(await exactOf(cdp, "#saved"), realized(everything));
  // Energy and carbon follow every page loaded.
  const s = await sumsOf(cdp);
  assert.ok(realized(everything) !== realized(PAGE1));
  assert.deepEqual([s.Energy[0], s.Carbon[0]], [kwhText(kwhOf(realized(everything))), co2Text(kwhOf(realized(everything)) * GRID_G)]);
  assert.equal(await run(cdp, () => document.querySelector("#coverage button")), null, "no more pages to load");
  assert.match(await run(cdp, () => document.getElementById("coverage").textContent), /124 run attempts loaded, newest first\. That is every attempt the report keeps/);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].method, "GET");
  // The older rows' missing workflow names fall back to the name the newer rows carry.
  const nightly = await run(cdp, () => [...document.querySelectorAll("#f-workflow option")].map((o) => o.textContent));
  assert.ok(nightly.includes("Nightly checks"), nightly.join(" | "));
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

test("an expired session or a bad page leaves the totals as they were", async () => {
  for (const [reply, text] of [
    [{ status: 401, headers: { "content-type": "text/plain" }, body: "Unauthorized" }, /Your session ended\. Sign in again/],
    [{ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(page([{ ...PAGE2[0], job_names: ["build"] }], null)) }, /did not match the expected format/],
    [{ status: 503, headers: { "content-type": "text/plain" }, body: "unavailable" }, /server answered 503/],
  ]) {
    const { cdp, problems } = await open(pages.history, HISTORY, DESKTOP, { answer: (r) => (r.url.includes("/data.json") ? reply : null) });
    await press(cdp, "#coverage button");
    await until(cdp, (s) => new RegExp(s).test(document.getElementById("coverage").textContent), text.source);
    assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
    assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr.run").length), 84);
    if (reply.status === 401) {
      assert.equal(await run(cdp, () => document.querySelector("#coverage a[href^='/auth/login']").getAttribute("href")), `/auth/login?return=${encodeURIComponent(`/${REPO}`)}`);
    }
    assert.deepEqual(problems, []);
  }
});

test("a refused older-history cursor keeps the totals, then starts again from the newest runs without mixing reads", async () => {
  const asked = [];
  const answer = (request) => {
    if (!request.url.startsWith(`${HISTORY}/data.json`)) return null;
    asked.push(request.url);
    if (request.url === `${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`) return { status: 400, headers: { "content-type": "text/plain" }, body: "Bad Request" };
    if (request.url === `${HISTORY}/data.json`) return { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(FRESH) };
    return null;
  };
  const { cdp, problems, logged, requests } = await open(pages.history, HISTORY, DESKTOP, { answer });
  const buttons = () => run(cdp, () => [...document.querySelectorAll("#coverage button")].map((b) => b.textContent));
  await press(cdp, "#coverage button");
  await until(cdp, () => /can no longer continue from where this page left off/.test(document.getElementById("coverage").textContent));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1), "the totals stay as they were");
  assert.deepEqual(await keysShown(cdp), PAGE1.map(keyOf));
  assert.deepEqual(await buttons(), ["Reload from the newest runs"], "the stale cursor is not offered again");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#more button")].map((b) => b.textContent)), ["Reload from the newest runs"]);
  await run(cdp, () => window.scrollTo(0, 0));
  await shot(cdp, "history-cursor-refused");
  await press(cdp, "#coverage button");
  await until(cdp, (k) => Boolean(document.querySelector(`#rows tr.run[data-key="${k}"]`)), keyOf(NEWER));
  assert.deepEqual(await keysShown(cdp), FRESH.rows.map(keyOf), "only the new read is held");
  assert.equal(await exactOf(cdp, "#saved"), realized(FRESH.rows));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(FRESH.rows));
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .slot").length), FRESH.rows.length);
  assert.deepEqual(await buttons(), ["Load older runs"], "the new read's own cursor takes over");
  assert.deepEqual(asked, [`${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`, `${HISTORY}/data.json`]);
  await clean(cdp, problems, logged, requests, [`${HISTORY}/data.json`]);
});

test("a failure that may pass keeps the cursor and tries the same one again", async () => {
  const replies = [
    null,
    { status: 503, headers: { "content-type": "text/plain" }, body: "unavailable" },
    { status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(page(PAGE2, null)) },
  ];
  const asked = [];
  const answer = (request) => {
    if (!request.url.startsWith(`${HISTORY}/data.json`)) return null;
    asked.push(request.url);
    return replies[asked.length - 1] ?? null;
  };
  const { cdp, problems } = await open(pages.history, HISTORY, DESKTOP, { answer });
  const coverage = () => run(cdp, () => document.getElementById("coverage").textContent);
  await press(cdp, "#coverage button");
  await until(cdp, () => /could not be loaded\. Check the connection and try again\./.test(document.getElementById("coverage").textContent));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  assert.match(await coverage(), /Try again/);
  await press(cdp, "#coverage button");
  await until(cdp, () => /server answered 503\./.test(document.getElementById("coverage").textContent));
  assert.equal(await exactOf(cdp, "#saved"), realized(PAGE1));
  await press(cdp, "#coverage button");
  await until(cdp, () => document.querySelectorAll("#rows tr.run").length === 124);
  assert.equal(await exactOf(cdp, "#saved"), realized(unique([...PAGE1, ...PAGE2])));
  assert.deepEqual(asked, Array(3).fill(`${HISTORY}/data.json?before=${encodeURIComponent(NEXT)}`));
  assert.doesNotMatch(await coverage(), /Try again|could not be loaded/);
  assert.deepEqual(problems, []);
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
  const worth = (r) => (r.comparison && (r.cost.priced_ms > 0 || (r.savings.realized_ms === 0 && !r.savings.unknown)) ? r.cost.usd_micros : -1);
  const shown = await keysShown(cdp);
  const values = shown.map((k) => worth(PAGE1.find((r) => keyOf(r) === k)));
  assert.deepEqual(values, values.slice().sort((a, b) => b - a));
  assert.equal(await run(cdp, () => document.querySelector("#runs th.c-cost").getAttribute("aria-sort")), "descending");
  const top = PAGE1.find((r) => keyOf(r) === shown[0]);
  assert.equal(await microsOf(cdp, "#cost"), costMicros(PAGE1), "sorting changes no total");
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-cost .num`).textContent, shown[0]),
    new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: top.cost.usd_micros < 1e6 ? 4 : 2 }).format(top.cost.usd_micros / 1e6));
  // By Saved: most first, older records with no Full and Stooped last.
  await press(cdp, "#runs .sort[data-sort='saved']");
  const saves = (await keysShown(cdp)).map((k) => PAGE1.find((r) => keyOf(r) === k)).map((r) => (r.comparison ? r.savings.realized_ms : -1));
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
  assert.match(s.Saved[1], new RegExp(` across ${compared(PAGE1).length} measured runs in view; left out: ${PAGE1.length - compared(PAGE1).length} older runs, ${untimedOf(PAGE1)} untimed commands$`));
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
      const clipped = [...document.querySelectorAll("h1, .big, .amt, .res, .toggle, .lede, .scope, .why")].filter((el) => el.getClientRects().length && el.scrollWidth > el.clientWidth + 1).map((el) => el.className || el.tagName);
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
