// The hosted reports dashboard (collector/internal/hosted/dashboard.*) in an isolated headless Chrome.
// Pages come from the Go presenter itself when a Go toolchain that can build the collector is on
// PATH, offline; otherwise from a mirror of its token assembly, and when Go is present the two are
// compared. Each page is served from inside the browser with its own Content-Security-Policy, and
// every other request is answered here or refused, so a load from the network fails the test.
//
// The report service behind a page is support/report-backend.mjs, compared here with the Go rollup view
// for view. A test keeps every question the page asks it, so what goes over the wire is part of what is
// tested: nothing on opening, and one question for each choice. Figures are compared exactly with sums
// computed here from the invented fixtures, never with the page's own arithmetic.
//
// STOOP_DASHBOARD_SHOTS=<directory outside the repository> also saves screenshots and the pages for
// review. STOOP_DASHBOARD_REQUIRE_GO=1 fails instead of falling back to the mirror.
import { test, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { findChrome, launchChrome, newTarget } from "./support/chrome.mjs";
import { PROVIDERS, SOURCES, UNNAMED_SOURCE, awkward, olderJobs, pageOf, projects, reportsOf } from "./support/provider-reports.mjs";
import { reportBackend } from "./support/report-backend.mjs";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const HOSTED = join(ROOT, "collector", "internal", "hosted");
const ORIGIN = "http://reports.invalid";
const REPO = "example/widgets";
const HISTORY = `${ORIGIN}/${REPO}`;
// An owner named like one of the service's own paths keeps the "/github" prefix in every link.
const RESERVED_REPO = "github/widgets";
const RESERVED = `${ORIGIN}/github/${RESERVED_REPO}`;
// The service's clock: the last 30 UTC days are 21 Nov to 20 Dec 2026 whenever the suite runs. The reader's own
// clock is set years away from it, since no date on the page may come from there.
const NOW = "2026-12-20T12:00:00Z";
const NOW_S = Date.parse(NOW) / 1000;
const READER_CLOCK = "2031-03-04T05:06:07Z";
const DESKTOP = { width: 1440, height: 900, mobile: false };
const MOBILE = { width: 390, height: 844, mobile: true };
const SMALL = { width: 320, height: 640, mobile: true };
const HOSTILE = '</script><img src=x onerror="window.__pwned=1"><b>notify</b>';

// ---------- the presenter, mirrored: the same token loop, escaping and policy as dashboard.go
const file = (name) => readFileSync(join(HOSTED, name));
const sha = (s) => `sha256-${createHash("sha256").update(s).digest("base64")}`;
const escapeHTML = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&#34;", "'": "&#39;" })[c]);
const embed = (json) => json.replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
// The tab icon every report page carries: the site's own, as reportentry.IconData spells it.
const ICON = `data:image/png;base64,${readFileSync(join(ROOT, "assets", "favicon-32.png")).toString("base64")}`;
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
// What a project's page fills in beside the rest (fill, dashboardShort and dashboardHeadline in dashboard.go): its
// source by a name short enough to show, broken only between its parts, and its provider's own words.
const shortSource = (source) => source.replace(/\{([0-9a-f]{8})-[0-9a-f-]{27}\}/g, "{$1…}");
const capital = (s) => s[0].toUpperCase() + s.slice(1);
function projectTokens({ repo, provider }) {
  const short = shortSource(repo);
  return {
    BASE: escapeHTML(provider.path), SHORT: escapeHTML(short), id: provider.id, name: provider.name,
    HEADLINE: short.split(/(?<=\/)/).map((part) => ([...part].length <= 20 ? `<span class="part">${escapeHTML(part)}</span>` : escapeHTML(part))).join("<wbr>"),
    HOME: provider.home === null ? "" : `<a class="repo-link" id="repo-link" href="${escapeHTML(provider.home)}">Source repository</a>`,
    run: provider.run, runs: `${provider.run}s`, Run: capital(provider.run), Runs: `${capital(provider.run)}s`, change: provider.change, Change: capital(provider.change),
  };
}
function mirror(history) {
  const css = file("dashboard.css").toString("utf8");
  const js = file("dashboard.js").toString("utf8");
  const tokens = {
    STYLE: css,
    SCRIPT: js,
    ICON,
    LOGO: inlineLogo(file("dashboard-logo.svg").toString("utf8")),
    FOG: file("dashboard-fog.webp").toString("base64"),
    REPO: escapeHTML(history.repo),
    MODE: history.mode === "public" ? "Public report" : "Private report",
    MODEKEY: history.mode,
    ...(history.provider ? projectTokens(history) : { BASE: escapeHTML(reportPath(history.repo)) }),
    DATA: `<script type="application/json" id="stoop-data">${embed(JSON.stringify(history))}</script>`,
  };
  // The template holds two pages: one for a repository on GitHub, and one for a project elsewhere (dashboardSide).
  let template = file("dashboard.html").toString("utf8")
    .replace(/^[ \t]*__DASHBOARD_IF_GITHUB__\n([\s\S]*?)(?:^[ \t]*__DASHBOARD_ELSE__\n([\s\S]*?))?^[ \t]*__DASHBOARD_END__\n/gm, (_, github, elsewhere = "") => (history.provider ? elsewhere : github));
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

// Renders every fixture through dashboard.go, offline, and answers every parity question with the Go rollup. Returns
// null when no Go toolchain here can build the collector without downloading anything, and throws when Go builds but
// refuses a page.
function goRender(fixtures, questions) {
  const dir = mkdtempSync(join(tmpdir(), "stoop-dashboard-"));
  try {
    for (const [name, history] of Object.entries(fixtures)) writeFileSync(join(dir, `${name}.input.json`), JSON.stringify(history));
    for (const [name, question] of Object.entries(questions)) writeFileSync(join(dir, `${name}.records.json`), JSON.stringify(question));
    const run = spawnSync("go", ["test", "./internal/hosted", "-run", "^TestDashboardRenderFixtures$", "-count=1"], {
      cwd: join(ROOT, "collector"), encoding: "utf8",
      env: { ...process.env, STOOP_DASHBOARD_FIXTURES: dir, GOTOOLCHAIN: "local", GOPROXY: "off", GOFLAGS: "-mod=readonly" },
    });
    const said = `${run.stdout ?? ""}${run.stderr ?? ""}`;
    if (run.error || /GOTOOLCHAIN=local|GOPROXY=off|module lookup disabled|missing go\.sum entry|cannot find module/.test(said)) return null;
    if (run.status !== 0) throw new Error(`the Go presenter refused a fixture:\n${said}`);
    const pages = {};
    for (const name of Object.keys(fixtures)) {
      pages[name] = {
        html: readFileSync(join(dir, `${name}.html`), "utf8"),
        csp: JSON.parse(readFileSync(join(dir, `${name}.headers.json`), "utf8"))["content-security-policy"],
        headers: JSON.parse(readFileSync(join(dir, `${name}.headers.json`), "utf8")),
        by: "go",
      };
    }
    // A view the Go side did not write is a failure to compare, never a comparison that passed.
    const views = Object.fromEntries(Object.keys(questions).map((name) => [name, JSON.parse(readFileSync(join(dir, `${name}.view.json`), "utf8"))]));
    return { pages, views };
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
  const mode = o.mode ?? "public";
  // o.price or o.sizes makes a version 2 record: Full and Ran command work (unless o.compare is false, in
  // which case nothing is measured and Saved is 0), a price for Saved, and per-command pairs. o.price is a
  // record from before runner sizes and job outcomes were kept; o.sizes names the runner sizes and carries a
  // breakdown. Without either the record is version 1, with its older figure, which the page leaves out.
  const v2 = Boolean(o.price || o.sizes);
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
  const sized = o.sizes ? sizesOf(savings, o.sizes, mode) : null;
  const cost = sized?.cost ?? (v2 ? priceOf(savings, o.price) : undefined);
  return {
    v: v2 ? 2 : 1, mode,
    run: {
      id: o.id, attempt: o.attempt ?? 1, workflow_id: o.workflowId, head_sha: commit(o.id), event: o.event, ref_kind: o.ref,
      pr_number: o.pr ?? null, started_at: o.start, updated_at: o.start + 540, conclusion: o.conclusion ?? "success",
    },
    totals, savings, commands, truncated: o.truncated ?? false,
    branch: o.branch ?? null, workflow: o.workflow ?? null,
    ...(cost ? { cost } : {}),
    ...(comparison ? { comparison } : {}),
    ...(sized ? { breakdown: { jobs: o.jobs ?? outcomesOf(totals, savings), ...(sized.classes.length ? { classes: sized.classes } : {}) } } : {}),
  };
}
// Published rates for a private repository, in millionths of a dollar a minute (collector/internal/hosted/schema.go).
// GitHub's own runners are free for a public one.
const RATES = {
  "github-linux-arm64": 5000, "github-linux-slim": 2000, "github-linux-x64": 6000, "github-macos": 62000, "github-windows-arm64": 10000, "github-windows-x64": 10000,
  "namespace-linux-amd64-2x4": 2000, "namespace-linux-amd64-4x8": 4000, "namespace-linux-amd64-8x16": 8000,
};
// The same sizes past the minutes a Namespace plan includes. Records are published at the prepaid rates above.
const OVERAGE = { "namespace-linux-amd64-2x4": 3000, "namespace-linux-amd64-4x8": 6000, "namespace-linux-amd64-8x16": 12000 };
// Saved priced by runner size: each size's share of it, or null for all the others leave, at its rate, rounded down to
// a millionth of a dollar. What the shares leave over has no published rate.
function sizesOf(savings, shares, mode) {
  const names = Object.keys(shares).sort();
  const part = (name) => Math.floor(savings.realized_ms * shares[name]);
  const parts = names.filter((name) => shares[name] !== null).reduce((a, name) => a + part(name), 0);
  const classes = names.map((name) => {
    const ms = shares[name] === null ? savings.realized_ms - parts : part(name);
    const rate = name.startsWith("github-") && mode === "public" ? 0 : RATES[name];
    return { class: name, usd_micros_per_minute: rate, realized_ms: ms, usd_micros: Number((BigInt(ms) * BigInt(rate)) / 60000n) };
  }).filter((c) => c.realized_ms > 0);
  const priced = classes.reduce((a, c) => a + c.realized_ms, 0);
  return {
    classes,
    cost: {
      rates: "stoop-rates/2", usd_micros: classes.reduce((a, c) => a + c.usd_micros, 0), priced_ms: priced, unpriced_ms: savings.realized_ms - priced,
      projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: savings.projected_ms,
    },
  };
}
// What became of the jobs, within what the record's own counts allow: a job is judged only with a complete record, one
// that ran in full needs a command that ran, a stooped or mixed one needs a command that was, and an omission that
// GitHub also listed as not run is counted once.
function outcomesOf(t, s) {
  const left = t.skipped + t.exited_early;
  const stooped = Math.min(Math.floor(t.tracked * 0.4), left);
  const mixed = Math.min(Math.floor((t.tracked - stooped) / 3), left - stooped);
  const full = Math.min(t.tracked - stooped - mixed, t.ran);
  const omitted = s.planner_ms > 0 ? t.not_run + 1 : 0;
  return { full, stooped, mixed, not_launched: omitted, other: t.jobs - full - stooped - mixed - Math.min(t.not_run, omitted) };
}
// One command's Full and Ran: a command that ran did the same work either way, a stooped one did none of
// it. Anything else, or a missing duration, stays unpaired.
function paired(c) {
  if (c.decision === "skip" && c.prior_ms !== null) return { ...c, without_ms: c.prior_ms, with_ms: 0 };
  if (c.decision === "run" && c.ms !== null) return { ...c, without_ms: c.ms, with_ms: c.ms };
  return c;
}
// Full and Ran for a record, with Saved set to their difference. With a command list, the pairs are
// its commands' plus the jobs the planner did not launch; without one, every timed command that ran is
// Full and Ran alike, and each skip or early exit adds its saving to Full.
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
    // Every ninth record is version 1 (no price). Of the rest, the older half were published before runner sizes and
    // job outcomes were kept. The newer half carry both: a free GitHub runner, one Namespace size or two, and some with
    // time on runners that have no published rate.
    if (i % 9 !== 4) {
      if (i < 62) o.price = { share: i % 5 === 0 ? 0.6 : 1, rate: i % 7 === 0 ? 0 : i % 2 ? 4000 : 2000 };
      else if (i % 7 === 0) o.sizes = { "github-linux-x64": null };
      else if (i % 5 === 0) o.sizes = { "namespace-linux-amd64-4x8": 0.6 };
      else if (i % 3 === 0) o.sizes = { "namespace-linux-amd64-2x4": 0.7, "namespace-linux-amd64-8x16": null };
      else o.sizes = { "namespace-linux-amd64-2x4": null };
    }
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
// The runs a page lists, twenty to a page, in the order given.
const PAGE = 20;
const paged = (rows, n = 1) => rows.slice((n - 1) * PAGE, n * PAGE);
const SINGLE = { ...ALL[100], commands: commandList(1024, 5000), truncated: true };
// A run published after the page was read, newer than any above.
const NEWER = record({
  id: 7000999001, start: SORTED[0].run.started_at + 3600, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 5, commands: 10, skipped: 4, ran: 6, command_ms: 90000, lookup_ms: 700, runner_ms: 3000000 },
  savings: { post_launch_ms: 240000 }, sizes: { "namespace-linux-amd64-2x4": null },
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
const PRIVATE = ALL.slice(118, 121).map((r) => ({ ...r, mode: "private", branch: r.branch === HOSTILE ? "feature/private" : r.branch, workflow: "CI" }));
// A current history: the shadow setting is gone, so no record in view carries an estimate.
const noShadow = (r) => {
  const savings = { ...r.savings, projected_ms: 0, overlap_commands: 0 };
  return r.cost ? { ...r, savings, cost: { ...r.cost, projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: 0 } } : { ...r, savings };
};
const CURRENT = SORTED.slice(0, 30).map(noShadow);
// Runs whose branch GitHub no longer names, among others it does: three more than the one in ALL.
const UNNAMED = SORTED.map((r, i) => ([7, 47, 87].includes(i) ? { ...r, branch: null } : r));
// The last 30 UTC days are the 30 dates that end today by the service's clock (NOW), and an attempt belongs
// to the day it started. These sit at the window's edges, each with a Saved of its own, so a sum names
// the attempts it holds.
const TODAY = Math.floor(NOW_S / 86400);
const FIRST = TODAY - 29;
const edge = (id, start, saved, extra = {}) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: 1, commands: 4, skipped: 2, ran: 2, command_ms: 20000, lookup_ms: 100, runner_ms: 600000 },
  savings: { post_launch_ms: saved }, price: { share: 1, rate: 2000 }, ...extra,
});
const EDGE = {
  tomorrow: edge(7300000001, (TODAY + 1) * 86400 + 3600, 11000),
  today: edge(7300000002, TODAY * 86400 + 7200, 22000),
  first: edge(7300000003, FIRST * 86400 + 60, 33000),
  before: edge(7300000004, FIRST * 86400 - 60, 44000),
};
const EDGES = [EDGE.tomorrow, EDGE.today, EDGE.first, EDGE.before];
// Attempts of every kind that can start inside the window. The line for the window counts only an attempt with
// a command that has both timings, and says how many it left out, so each kind is here:
// - a run the reporter could pair, with a Saved of its own (edge above);
// - a run whose comparison holds only commands without both timings, as the reporter emits when none has a pair
//   (src/report/savings.rs: matched 0, unmatched N): the attempt's own page says "Not measured";
// - a run whose commands all ran, so Full and Ran are the same: a measured zero, which is not unmeasured;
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
// A reading of the README badge: when it was read, how many CI jobs it counted, and its signed figure in milliseconds.
// Stoop Metrics gives the service the current one as a page opens, and a CI report may have published an older one with
// its attempt (badge_snapshot). Readings overlap, so the page shows one of them and never adds them up.
const reading = (asOf, ms, jobs = 340) => ({ as_of: asOf, jobs, net_saved_ms: ms });
const withReading = (r, asOf, ms, jobs) => ({ ...r, badge_snapshot: reading(asOf, ms, jobs) });
// The current one, read a minute before the service's clock: 45 h 12 m and all but a millisecond of the next minute, a
// figure that no attempt here published, so a published one drawn in its place shows.
const CURRENT_BADGE = reading(NOW_S - 60, 162779999, 512);
// 1 h 12 m and a second, read two minutes before the service's clock, beside attempts that carry none.
const READ = withReading(MIX.paired[0], NOW_S - 120, 4321000);
// Three readings. The newest is on an attempt that started earlier than another's, and it is neither the largest
// figure nor the first row: the page shows it alone.
const READINGS = [
  withReading(MIX.paired[1], NOW_S - 3 * 86400, 600000, 290),
  withReading(MIX.paired[0], NOW_S - 3600, 7559999, 412),
  withReading(MIX.zero, NOW_S - 12 * 86400, 120000, 77),
];
// More runs than a page lists, with the newest reading on one that only the second page lists: it started earlier,
// and its report was read later. A run on the first page carries a reading ten days old.
const READING_DEEP = Array.from({ length: 25 }, (_, i) => edge(7800000001 + i, inWindow(27) - i * 3600, 1000 + i))
  .map((r, i) => (i === 0 ? withReading(r, NOW_S - 10 * 86400, 600000, 120) : i === 22 ? withReading(r, NOW_S - 600, 7559999, 412) : r));
// The README badge's own cases, and the value each one draws (collector/badge/cases.json and golden/*.svg).
const BADGE_DIR = join(ROOT, "collector", "badge");
const drawnBy = (name) => [...readFileSync(join(BADGE_DIR, "golden", `${name}.svg`), "utf8").matchAll(/lengthAdjust="spacing">([^<]*)<\/text>/g)][1][1];
const BADGE_CASES = JSON.parse(readFileSync(join(BADGE_DIR, "cases.json"), "utf8")).filter((c) => c.kind === "ci" && c.net_ms !== null)
  .map((c) => ({ name: c.name, ms: c.net_ms, value: drawnBy(c.name) }));
// The badge's steps at their edges and at the ends of the safe range, as the page words them: down to whole minutes,
// never to the nearest one.
const READING_EDGES = {
  1: "Under 1 minute", 59999: "Under 1 minute", 60000: "1m", 119999: "1m", 3599999: "59m", 3600000: "1h", 7559999: "2h, 5m", 90061000: "1d, 1h, 1m",
  3364800000: "5w, 3d, 22h, 40m",
  [Number.MAX_SAFE_INTEGER]: "285,616y, 21w, 4d, 8h, 59m", 0: "No net saving", [-1]: "No net saving", [-Number.MAX_SAFE_INTEGER]: "No net saving",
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
const namedRun = (id, start, saved, workflowId, workflow, branch, unknown = 0) => record({
  id, start, ref: "branch", event: "push", workflowId, branch, workflow,
  totals: { tracked: 1, commands: 4, skipped: 2, ran: 2, command_ms: 20000, lookup_ms: 100, runner_ms: 600000 },
  savings: { post_launch_ms: saved, unknown }, price: { share: 1, rate: 2000 },
});
// Runs whose breakdown changes order with a filter: CI leads Release over all of them, and Release leads among the
// ones with evidence gaps, so the line for CI moves from the first place to the second when that filter is answered.
const FLIP = [
  namedRun(7600000001, inWindow(25), 20000, 101, "CI", "main"), namedRun(7600000002, inWindow(24), 10000, 202, "Release", "main", 1),
  namedRun(7600000003, inWindow(10), 5000, 101, "CI", "main", 1),
];
// Jobs counted by outcome, on three days: every attempt records them, only one of two does, and none does. The day in
// the middle has as many jobs as the first and takes a tenth of its time, so a column cannot be drawn from time.
const jobsRun = (id, start, jobs, post, extra = {}) => record({
  id, start, ref: "branch", event: "push", workflowId: 101, branch: "main", workflow: "CI",
  totals: { tracked: jobs.full + jobs.stooped + jobs.mixed, partial: jobs.other, not_run: jobs.not_launched, commands: 40, skipped: 20, ran: 20, command_ms: post, lookup_ms: 100, runner_ms: 600000 },
  savings: { post_launch_ms: post, planner_ms: jobs.not_launched ? post / 2 : 0 }, sizes: { "namespace-linux-amd64-4x8": null }, jobs, ...extra,
});
const OUTCOME_ROWS = [
  jobsRun(7900000001, inWindow(20), { full: 5, stooped: 3, mixed: 1, not_launched: 2, other: 1 }, 600000),
  jobsRun(7900000002, inWindow(20, 7200), { full: 1, stooped: 0, mixed: 0, not_launched: 0, other: 7 }, 60000),
  jobsRun(7900000003, inWindow(22), { full: 2, stooped: 10, mixed: 0, not_launched: 8, other: 0 }, 60000),
  edge(7900000004, inWindow(22, 7200), 30000),
  edge(7900000005, inWindow(25), 40000),
];
// Saved priced by runner size, in a private repository: two runs on one Namespace size, one split between GitHub and
// another Namespace size, one priced before sizes were kept, and one with no published rate.
const PRICED = [
  [{ "namespace-linux-amd64-2x4": null }, 744000], [{ "github-linux-x64": 0.5, "namespace-linux-amd64-8x16": null }, 3600000], [null, 600000], [{}, 120000],
  [{ "namespace-linux-amd64-2x4": null }, 45001],
].map(([sizes, saved], i) => edge(7950000001 + i, inWindow(5 + i), saved, { mode: "private", ...(sizes ? { sizes, price: undefined } : { price: { share: 1, rate: 4000 } }) }));
// The same with none of it on Namespace: two of GitHub's sizes, which have one rate for a private repository.
const GITHUB = [["github-linux-x64", 1200000], ["github-linux-arm64", 480000]]
  .map(([size, saved], i) => edge(7960000001 + i, inWindow(8 + i), saved, { mode: "private", sizes: { [size]: null }, price: undefined }));
// Two runs of 50 ms each on one Namespace size. Each is worth 1 and 2 millionths of a dollar once it is rounded down.
const FLOORS = [0, 1].map((i) => edge(7970000001 + i, inWindow(9 + i), 50, { sizes: { "namespace-linux-amd64-2x4": null }, price: undefined }));
const LONG_TIME = edge(7970000010, inWindow(9), 3364800000);
const INTERRUPTED = Array.from({ length: 120 }, (_, i) => record({
  id: 7990000000 + i, start: inWindow(10, i), workflowId: 101, event: "push", ref: "branch", conclusion: "cancelled",
  totals: { partial: 1, commands: i % 2 }, savings: { unknown: i % 2 },
}));
const INTERRUPTED_GAP = record({
  id: 7990000120, start: inWindow(10, 120), workflowId: 101, event: "push", ref: "branch", conclusion: "cancelled",
  totals: { partial: 1, unavailable: 3 }, savings: { unverified: 1 },
});

// ---------- the reports: one answer of the service for each set of runs, as the page's own data island carries it.
// badge: what Stoop Metrics answered as the page opened, or nothing from a service that never asks it.
const report = (rows, choice = {}, { repo = REPO, mode = "public", badge } = {}) => reportBackend({ repo, mode, rows, now: NOW_S, badge }).page(choice);
const attempt = (r, { repo = REPO } = {}) => ({ schema: "stoop.hosted.history/1", repo, mode: r.mode, rows: [r], next: null });
const ROWS = {
  history: ALL,
  interruptions: [...INTERRUPTED, INTERRUPTED_GAP],
  longTime: [LONG_TIME],
  current: CURRENT,
  empty: [],
  uncompared: SORTED.slice(0, 84).filter((r) => r.v === 1).slice(0, 8),
  tiny: [TINY],
  free: [{ ...TINY, cost: { ...TINY.cost, usd_micros: 0 } }],
  untimed: UNTIMED,
  unnamed: UNNAMED,
  outcomes: OUTCOME_ROWS,
  // The 30 dates of the window, and the day on either side of them.
  windowAll: EDGES,
  // Two attempts with a measurement, three without, one before the window and one after it.
  windowMixed: [...MIX.paired, ...MIX.unpaired, MIX.older, MIX.before, MIX.tomorrow],
  // Two with a measurement, one whose comparison holds nothing paired, and a version 2 record that carries no
  // comparison at all.
  windowBare: [...MIX.paired, MIX.unpaired[0], MIX.bare, MIX.before],
  // No attempt in the window has a command with both timings: three kinds of attempt, none of them measured.
  windowUnmeasured: [...MIX.unpaired, MIX.older, MIX.bare, MIX.before],
  // A measured zero.
  windowZero: [MIX.zero, MIX.before],
  // A measured zero beside one attempt without timings.
  windowZeroMixed: [MIX.zero, MIX.unpaired[0], MIX.before],
  // One attempt only, without timings.
  windowOneUnmeasured: [MIX.unpaired[0]],
  // Attempts only before the window.
  windowOnlyBefore: [MIX.before],
  // Nothing measured: two attempts whose comparison holds only commands without both timings, three each.
  noneMeasured: MIX.unpaired,
  // The same, beside an older record and a version 2 record that carries no comparison.
  noneMeasuredOlder: [...MIX.unpaired, MIX.older, MIX.bare],
  // A measured zero alone, and beside an attempt with no paired command.
  zeroAlone: [MIX.zero],
  zeroBeside: [MIX.zero, MIX.unpaired[0]],
  // Nothing counted in the one comparison there is.
  emptyComparison: [emptyRun(7700000001, inWindow(3))],
  // Saved whose emissions come to 1,200 g and to 400 g: ms × 5.4 W ÷ 3,600,000,000 × 460 g.
  threeMiles: [edge(7980000001, inWindow(3), 1739130435)],
  oneMile: [edge(7980000002, inWindow(3), 579710145)],
  // The breakdown changes order with a filter.
  flip: FLIP,
  // Amounts too small to add before they are rounded.
  floors: FLOORS,
  // Long names in the filters.
  longNames: [namedRun(7500000001, inWindow(4), 12000, 505, LONG, LONG), namedRun(7500000002, inWindow(9), 15000, 505, LONG, LONG), namedRun(7500000003, inWindow(6), 9000, 101, "CI", "main")],
  // The current badge figure over two pages of runs whose own readings are older and lower, and the same runs when no CI
  // job has reported, and when the current one could not be read.
  live: READING_DEEP,
  liveNone: READING_DEEP,
  lost: READING_DEEP,
  // Not read, with no reading published either.
  missing: MIX.paired,
  // Nothing published yet, in a repository whose badge has a figure, or none, or could not be read.
  liveEmpty: [],
  noneEmpty: [],
  missingEmpty: [],
  // A badge reading beside attempts that carry none, an older record among them.
  readingSaved: [READ, MIX.paired[1], ...MIX.unpaired, MIX.older],
  // A reading of exactly zero, and one below it.
  readingZero: [withReading(MIX.paired[0], NOW_S - 120, 0), MIX.paired[1]],
  readingNegative: [withReading(MIX.paired[0], NOW_S - 120, -300), MIX.paired[1]],
  readingNewest: READINGS,
  readingDeep: READING_DEEP,
  // A breakdown line and a day whose runs measured nothing, beside lines and days that did, a measured zero among them.
  whereMixed: [...MIX.paired, MIX.zero, WHERE.release, ...WHERE.pr],
};
// What Stoop Metrics answered as each of these pages opened: a reading, null when no CI job has reported, and false when
// it did not answer. Every other page comes from a service that never asks. The badge's own cases each stand over a run
// that published another figure.
const BADGES = { live: CURRENT_BADGE, liveNone: null, lost: false, missing: false, liveEmpty: CURRENT_BADGE, noneEmpty: null, missingEmpty: false };
for (const [name, ms] of [...BADGE_CASES.map((c) => [`badge-${c.name}`, c.ms]), ...Object.keys(READING_EDGES).map((ms) => [`reading${ms}`, Number(ms)])]) {
  ROWS[name] = [withReading(MIX.paired[0], NOW_S - 7200, 600000), MIX.paired[1]];
  BADGES[name] = reading(NOW_S - 60, ms);
}
const FIXTURES = {
  ...Object.fromEntries(Object.entries(ROWS).map(([name, rows]) => [name, report(rows, {}, { badge: BADGES[name] })])),
  private: report(PRIVATE, {}, { mode: "private", badge: CURRENT_BADGE }),
  priced: report(PRICED, {}, { mode: "private" }),
  github: report(GITHUB, {}, { mode: "private" }),
  reserved: report(SORTED.slice(0, 12), {}, { repo: RESERVED_REPO }),
  // The page an address's own query opens: filtered, and part way through the list.
  queried: report(ALL, { source: "pull_request", page: 2 }),
  queriedInterruptions: report(ROWS.interruptions, { interrupted: true, page: 2 }),
  // The page an older bookmark opens: from its place in the history to the end of the page it is on, and past the end.
  placed: reportBackend({ repo: REPO, mode: "public", rows: ALL, now: NOW_S }).placed(30),
  livePlaced: reportBackend({ repo: REPO, mode: "public", rows: READING_DEEP, now: NOW_S, badge: CURRENT_BADGE }).placed(5),
  pastEnd: reportBackend({ repo: REPO, mode: "public", rows: SORTED.slice(0, 40), now: NOW_S }).placed(40),
  // The same, part way down the only page there is.
  placedOnly: reportBackend({ repo: REPO, mode: "public", rows: SORTED.slice(0, 15), now: NOW_S }).placed(5),
  // One attempt's own page.
  single: attempt(SINGLE),
  interruptedRun: attempt(INTERRUPTED[1]),
  reservedRun: attempt(SORTED[3], { repo: RESERVED_REPO }),
  readingRun: attempt(READ),
  unmeasuredRun: attempt(MIX.unpaired[0]),
  pricedRun: attempt(PRICED[1]),
  olderRun: attempt(SORTED.find((r) => r.v === 1 && r.savings.realized_ms > 0)),
};
// ---------- projects whose CI is not GitHub's: each provider's own report, one of its runs, and the runs that leave
// something out. Their rows are the service's, added up from their jobs' reports (support/provider-reports.mjs).
const PROJECTS = projects(NOW_S);
const AWKWARD = awkward(NOW_S, HOSTILE);
const OLDER_JOBS = olderJobs(NOW_S);
const ODD = Object.values(AWKWARD);
const projectOf = (id, rows = PROJECTS[id], { repo = SOURCES[id], provider = PROVIDERS[id], mode = rows[0]?.mode ?? "public" } = {}) => ({ id, repo, provider, mode, rows });
const PROJECT = {
  ...Object.fromEntries(Object.keys(PROVIDERS).map((id) => [id, projectOf(id)])),
  awkward: projectOf("gitlab", ODD), olderJobs: projectOf("circleci", OLDER_JOBS), noJobs: projectOf("bitbucket", []),
  // A Bitbucket repository known by its IDs alone, with nowhere to link to.
  idsOnly: projectOf("bitbucket", PROJECTS.bitbucket, { repo: UNNAMED_SOURCE, provider: { ...PROVIDERS.bitbucket, home: null, changes: null, commits: null } }),
};
const askProject = ({ repo, provider, mode, rows }) => reportBackend({ repo, provider, mode, rows, now: NOW_S });
// One run of a project on its own page, where every command its jobs published is listed, and all its jobs when its
// provider said what they are.
const projectRun = ({ repo, provider, mode }, row, jobs) => ({ schema: "stoop.project.run/1", repo, mode, provider, rows: [pageOf(row, jobs)], next: null });
const LATEST = Object.fromEntries(Object.keys(PROVIDERS).map((id) => [id, PROJECTS[id].filter((r) => r.run.pr_number !== null && r.savings.realized_ms > 0).at(-1)]));
const GITLAB_JOBS = { total: 14, not_run: 3, pending: 0, failed: 1, runner_ms: 1834000, truncated: false };
const PROJECT_RUNS = {
  gitlabRun: [PROJECT.gitlab, LATEST.gitlab, GITLAB_JOBS], circleciRun: [PROJECT.circleci, LATEST.circleci], buildkiteRun: [PROJECT.buildkite, LATEST.buildkite],
  bitbucketRun: [PROJECT.bitbucket, LATEST.bitbucket, { ...GITLAB_JOBS, total: 300, truncated: true, runner_ms: null }],
  farRun: [PROJECT.awkward, AWKWARD.far], olderJobsRun: [PROJECT.olderJobs, OLDER_JOBS[5]], hostileRun: [PROJECT.awkward, AWKWARD.hostile],
};
const addFixture = (name, body) => {
  if (Object.hasOwn(FIXTURES, name)) throw new Error(`two fixtures are named ${name}`);
  FIXTURES[name] = body;
};
for (const [name, p] of Object.entries(PROJECT)) addFixture(name, askProject(p).view());
for (const [name, [p, row, jobs]] of Object.entries(PROJECT_RUNS)) addFixture(name, projectRun(p, row, jobs));
// Where a page of one attempt is served, and everything else at the report's own address.
const runAt = (at, r) => `${at}/runs/${r.run.id}/attempts/${r.run.attempt}`;
const projectAt = (p, row = null) => `${ORIGIN}${p.provider.path}${row === null ? "" : `/-/runs/${row.key}`}`;
const ADDRESS = {
  interruptedRun: runAt(HISTORY, INTERRUPTED[1]),
  single: runAt(HISTORY, SINGLE), reservedRun: runAt(RESERVED, SORTED[3]), readingRun: runAt(HISTORY, READ), unmeasuredRun: runAt(HISTORY, MIX.unpaired[0]),
  pricedRun: runAt(HISTORY, PRICED[1]), olderRun: runAt(HISTORY, FIXTURES.olderRun.rows[0]), reserved: RESERVED,
  queried: `${HISTORY}?source=pull_request&page=2`, queriedInterruptions: `${HISTORY}?interrupted=1&page=2`,
  placed: `${HISTORY}?before=c2-older`, pastEnd: `${HISTORY}?before=c9-older`, placedOnly: `${HISTORY}?before=c1-older`,
  livePlaced: `${HISTORY}?before=c3-older`,
  ...Object.fromEntries(Object.entries(PROJECT).map(([name, p]) => [name, projectAt(p)])),
  ...Object.fromEntries(Object.entries(PROJECT_RUNS).map(([name, [p, row]]) => [name, projectAt(p, row)])),
};
// Questions put to the mock service and to the Go rollup alike: every filter, order, search and page, on their own and
// together, over runs of every kind. Each is asked twice, by a reader that wants overage and by one from before it.
const QUESTIONS = Object.fromEntries([
  ["all", ALL, {}], ["page", ALL, { page: 3 }], ["last", ALL, { page: 7 }], ["past", ALL, { page: 99 }], ["source", ALL, { source: "merge_queue" }], ["workflow", ALL, { workflow: "303" }],
  ["gaps", ALL, { gaps: true }], ["unpriced", ALL, { unpriced: true }], ["cost", ALL, { sort: "cost" }], ["cheapest", ALL, { sort: "cost", dir: "asc", page: 2 }],
  ["saved", ALL, { sort: "saved" }], ["least", ALL, { sort: "saved", dir: "asc" }], ["oldest", ALL, { dir: "asc", page: 2 }], ["pull", ALL, { q: `#${ALL.find((r) => r.run.pr_number).run.pr_number}` }],
  ["run", ALL, { q: String(ALL[40].run.id) }], ["commit", ALL, { q: ALL[41].run.head_sha.slice(0, 9).toUpperCase() }], ["branch", ALL, { q: "  Feature/Widget-1 " }], ["nothing", ALL, { q: "no-such-branch" }],
  ["together", ALL, { source: "pull_request", workflow: "101", gaps: true, q: "widget", sort: "saved", dir: "asc" }], ["unnamed", UNNAMED, { q: "main" }], ["none", [], {}],
  ["edges", EDGES, {}], ["mixed", ROWS.windowMixed, {}], ["where", ROWS.whereMixed, {}], ["readings", READING_DEEP, { page: 2 }], ["outcomes", OUTCOME_ROWS, {}], ["priced", PRICED, {}, "private"],
  ["interruptions", ROWS.interruptions, {}], ["interruption-gaps", ROWS.interruptions, { gaps: true }],
  ["interrupted-page", ROWS.interruptions, { interrupted: true, page: 2 }],
  ["interrupted-and-gaps", ROWS.interruptions, { interrupted: true, gaps: true }],
  ["priciest", PRICED, { sort: "cost" }, "private"], ["github", GITHUB, { sort: "cost" }, "private"], ["floors", FLOORS, {}],
].flatMap(([name, rows, choice, mode = "public"]) => [true, false].map((overage) => [`ask-${name}${overage ? "" : "-before"}`, {
  now: NOW_S, repo: REPO, mode, rows, query: { source: "all", workflow: "all", q: "", gaps: false, unpriced: false, sort: "started", dir: "desc", page: 1, ...choice, overage },
}])));
// The same of a project, whose runs the Go side first adds up for itself, from the job reports sent with them.
for (const [name, p, choice = {}] of [
  ["gitlab", PROJECT.gitlab], ["gitlab-page", PROJECT.gitlab, { page: 3 }], ["gitlab-train", PROJECT.gitlab, { source: "merge_queue" }], ["gitlab-gaps", PROJECT.gitlab, { gaps: true, sort: "saved", dir: "asc" }],
  ["gitlab-change", PROJECT.gitlab, { q: ` !${LATEST.gitlab.run.pr_number} ` }], ["gitlab-number", PROJECT.gitlab, { q: `#${LATEST.gitlab.run.pr_number}` }], ["gitlab-key", PROJECT.gitlab, { q: LATEST.gitlab.key }],
  ["gitlab-short-key", PROJECT.gitlab, { q: LATEST.gitlab.key.slice(0, 6) }], ["gitlab-commit", PROJECT.gitlab, { q: LATEST.gitlab.commit.slice(0, 9).toUpperCase() }], ["gitlab-branch", PROJECT.gitlab, { q: "FEATURE/" }],
  ["circleci", PROJECT.circleci, { page: 2 }], ["circleci-key", PROJECT.circleci, { q: LATEST.circleci.key.slice(0, 8) }], ["circleci-nothing", PROJECT.circleci, { q: "no-such-branch" }],
  ["buildkite", PROJECT.buildkite], ["buildkite-cost", PROJECT.buildkite, { sort: "cost" }], ["buildkite-cheapest", PROJECT.buildkite, { sort: "cost", dir: "asc", page: 2 }], ["buildkite-unpriced", PROJECT.buildkite, { unpriced: true }],
  ["bitbucket", PROJECT.bitbucket, { dir: "asc" }], ["awkward", PROJECT.awkward], ["awkward-key", PROJECT.awkward, { q: AWKWARD.longKey.key }], ["olderJobs", PROJECT.olderJobs], ["noJobs", PROJECT.noJobs],
]) {
  const { repo, provider, mode, rows } = p;
  QUESTIONS[`ask-project-${name}`] = {
    now: NOW_S, repo, provider, mode, rows, jobs: rows.map(reportsOf),
    query: { source: "all", workflow: "all", q: "", gaps: false, unpriced: false, sort: "started", dir: "desc", page: 1, ...choice, overage: false },
  };
}
const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
// Saved counts only measured records, version 2 with Full and Ran; older records are left out.
const realized = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.savings.realized_ms : 0), 0);
const costMicros = (rows) => rows.reduce((a, r) => a + (r.comparison ? r.cost.usd_micros : 0), 0);
// One attempt at overage rates, or null when it has no Namespace size: its published cost, with each of those sizes at
// its overage rate instead, rounded down on its own. An amount with no size recorded stays as it is.
function overageOf(r) {
  const sizes = isMeasured(r) ? (r.breakdown?.classes ?? []).filter((c) => OVERAGE[c.class]) : [];
  return sizes.length ? sizes.reduce((a, c) => a - c.usd_micros + Number((BigInt(c.realized_ms) * BigInt(OVERAGE[c.class])) / 60000n), r.cost.usd_micros) : null;
}
const overMicros = (rows) => rows.reduce((a, r) => a + (overageOf(r) ?? costMicros([r])), 0);
const legacyMicros = (rows) => costMicros(rows.filter((r) => isMeasured(r) && !r.breakdown));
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
// Runs with evidence gaps, and measured ones whose Saved has no rate at all.
const interrupted = (r) => r.run.conclusion === "cancelled" && r.totals.partial > 0 &&
  r.totals.unavailable + r.totals.pending + r.savings.unverified + r.savings.conflicts === 0;
const gappy = (r) => !interrupted(r) && r.savings.unknown + r.savings.unverified + r.savings.conflicts + r.totals.partial + r.totals.unavailable + r.totals.pending > 0;
const dark = (r) => isMeasured(r) && r.savings.realized_ms > 0 && r.cost.priced_ms === 0;
// The runs a search names, by any of the four things it looks at.
const searched = (rows, text) => {
  const t = text.toLowerCase().replace(/^#/, "");
  return rows.filter((r) => String(r.run.pr_number) === t || String(r.run.id) === t || (t.length >= 4 && r.run.head_sha.startsWith(t)) || (r.branch ?? "").toLowerCase().includes(t));
};
const untimedOf = (rows) => rows.reduce((a, r) => a + r.savings.unknown, 0);
const projectedOf = (rows) => rows.reduce((a, r) => a + r.savings.projected_ms, 0);
// Energy and carbon at the page's two averages, figured here from the fixtures: Saved hours × 5.4 W ÷
// 1,000, then × 460 g CO2e per kWh, to two significant figures after "about". The drive is those grams at the US EPA's
// 400 g of CO2 a mile. Each figure is held on one line by no-break spaces (NB).
const NB = "\u00a0";
const ENERGY_W = 5.4;
const GRID_G = 460;
const CAR_G = 400;
const sig = (v, n) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: n }).format(v);
const kwhOf = (ms) => ((ms / 3600000) * ENERGY_W) / 1000;
const kwhText = (v) => (v === 0 ? `0${NB}kWh` : v < 0.0001 ? `<0.0001${NB}kWh` : `about${NB}${sig(v, 2)}${NB}kWh`);
const co2Text = (g) => (g === 0 ? `0${NB}g${NB}CO2e` : g < 0.01 ? `<0.01${NB}g${NB}CO2e`
  : Number(g.toPrecision(2)) >= 1000 ? `about${NB}${sig(g / 1000, 2)}${NB}kg${NB}CO2e` : `about${NB}${sig(g, 2)}${NB}g${NB}CO2e`);
const milesText = (v) => (v === 0 ? `0${NB}miles` : v < 0.01 ? `<0.01${NB}miles` : `about${NB}${sig(v, 2)}${NB}${sig(v, 2) === "1" ? "mile" : "miles"}`);
const TAILPIPE = "÷ 400 g CO2 a mile from a typical car's tailpipe";
const hoursText = (ms) => (ms > 0 && ms < 36000 ? sig(ms / 3600000, 3) : new Intl.NumberFormat("en-US", { maximumFractionDigits: 4 }).format(ms / 3600000));
// The energy statement as drawn: each label with its figure (null when there is none) and how it was made.
const sumsOf = (cdp) => run(cdp, () => Object.fromEntries([...document.querySelectorAll("#sums > div")].map((d) => [
  d.querySelector("dt").textContent, [d.querySelector(".res")?.textContent ?? null, d.querySelector(".how, .none").textContent],
])));

// ---------- the browser
const rendered = goRender(FIXTURES, QUESTIONS);
if (!rendered && process.env.STOOP_DASHBOARD_REQUIRE_GO === "1") throw new Error("STOOP_DASHBOARD_REQUIRE_GO=1, but no Go toolchain here can build the collector offline");
const pages = rendered?.pages ?? Object.fromEntries(Object.entries(FIXTURES).map(([name, h]) => [name, mirror(h)]));
if (process.env.STOOP_DASHBOARD_SHOTS) {
  for (const [name, p] of Object.entries(pages)) writeFileSync(join(process.env.STOOP_DASHBOARD_SHOTS, `${name}.html`), p.html);
}
let chrome;
before(async () => { chrome = await launchChrome(findChrome()); });
afterEach(() => chrome?.closePages());
after(async () => { await chrome?.close(); });

const run = (cdp, fn, ...args) => cdp.evaluate(`(${fn})(${args.map((a) => JSON.stringify(a)).join(", ")})`);
const settle = (cdp) => cdp.evaluate("document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))");
// Waits inside the page until fn returns true, for a fetch the page answers asynchronously.
const until = (cdp, fn, ...args) => cdp.evaluate(`new Promise((resolve, reject) => { const t0 = performance.now(); const tick = () => { let ok = false; try { ok = (${fn})(${args.map((a) => JSON.stringify(a)).join(", ")}); } catch {} if (ok) resolve(true); else if (performance.now() - t0 > 10000) reject(new Error("condition not met")); else requestAnimationFrame(tick); }; tick(); })`);

// Installed before the page's own script runs: a clock that is not the service's, and a count of the page's questions
// in flight at once. With hold, each question waits inside the page until window.__release() lets them all through, or
// window.__release(n) the nth alone. With deaf, giving up on a question does not stop its answer from coming back, as
// when it is already on its way.
const probe = ({ hold = false, deaf = false } = {}) => `(() => {
  const Real = Date;
  const shift = Real.parse(${JSON.stringify(READER_CLOCK)}) - Real.now();
  window.Date = class extends Real {
    constructor(...args) { if (args.length) super(...args); else super(Real.now() + shift); }
    static now() { return Real.now() + shift; }
  };
  const flight = { now: 0, most: 0, asked: [] };
  const gates = [];
  let through = ${!hold};
  const real = window.fetch.bind(window);
  window.fetch = (address, init = {}) => {
    const url = String(address);
    if (!url.includes("/data.json")) return real(address, init);
    flight.now += 1;
    flight.most = Math.max(flight.most, flight.now);
    flight.asked.push(url);
    const gate = through ? Promise.resolve() : new Promise((open) => gates.push(open));
    const { signal, ...rest } = init;
    return gate.then(() => real(address, ${deaf} ? rest : init)).finally(() => { flight.now -= 1; });
  };
  window.__release = (n) => {
    if (n === undefined) through = true;
    (n === undefined ? gates : [gates[n]]).forEach((open) => open());
  };
  window.__flight = flight;
})()`;

// The service behind a page: every question is answered by the mock backend over these runs, and kept as it went over
// the wire. reply, when given, may answer one itself: with a status and body, or null to lose the connection. older: a
// service from before overage, which takes no notice of the header that asks for it.
function service(rows, { repo = REPO, mode = "public", reply = null, older = false, provider = null } = {}) {
  const at = `${ORIGIN}${provider ? provider.path : reportPath(repo)}/data.json`;
  const backend = reportBackend({ repo, mode, rows, now: NOW_S, provider });
  const wire = [];
  const answer = (request) => {
    if (!request.url.startsWith(`${at}?`)) return null;
    const header = (key) => Object.entries(request.headers).find(([name]) => name.toLowerCase() === key)?.[1] ?? null;
    const search = header("x-stoop-search");
    const rates = header("x-stoop-rates");
    wire.push({ method: request.method, url: request.url, search, rates });
    const own = reply?.(wire.length, wire[wire.length - 1]);
    if (own !== undefined) return own;
    const { status, body } = backend.answer(new URL(request.url).search, search, older ? null : rates);
    return { status, headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
  };
  // Each question in short, in the order asked: "page=1&source=branch", and a search after it.
  const asked = () => wire.map((w) => `${w.url.slice(at.length + 1).replace(/^view=report&/, "")}${w.search === null ? "" : ` search:${decodeURIComponent(w.search)}`}`);
  return { answer, wire, asked, view: backend.view, allowed: [`${at}?view=report&`] };
}

// By default nothing answers, so a page that asks for anything loses the connection and is caught by clean.
async function open({ html, csp }, url = HISTORY, view = DESKTOP, { dark = false, answer = () => null, hold = false, deaf = false } = {}) {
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
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: probe({ hold, deaf }) });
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
// A page with the service behind it, over the runs its own first answer was made from.
const openLive = async (name, { url = ADDRESS[name] ?? HISTORY, view = DESKTOP, rows = ROWS[name], reply = null, older = false, mode = "public", ...opts } = {}) => {
  const live = service(rows, { reply, older, mode });
  return { live, ...(await open(pages[name], url, view, { answer: live.answer, ...opts })) };
};
// The same for a project's report, by the name of its fixture.
const openProject = async (name, { url = ADDRESS[name], view = DESKTOP, reply = null, ...opts } = {}) => {
  const { rows, ...project } = PROJECT[name];
  const live = service(rows, { ...project, reply });
  return { live, ...(await open(pages[name], url, view, { answer: live.answer, ...opts })) };
};
// Nothing is on its way: the last question was answered, or failed.
const answered = async (cdp) => {
  await until(cdp, () => document.getElementById("main").dataset.asking === undefined);
  await settle(cdp);
};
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
// Changes one of the filter controls as a reader does, and waits for the answer. Words typed in the search field ask
// for nothing until they are searched for, so searching presses Enter on the field.
async function setField(cdp, selector, value) {
  await run(cdp, (s, v) => {
    const el = document.querySelector(s);
    if (el.type === "checkbox") el.checked = v;
    else el.value = v;
    el.dispatchEvent(new Event(el.type === "search" ? "input" : "change", { bubbles: true }));
    el.focus();
  }, selector, value);
  if (selector === "#f-query") await key(cdp, "Enter");
  await answered(cdp);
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
  return point;
}
// Elements that leave the viewport sideways, outside the boxes that scroll on purpose: data tables,
// and the section strip, which scrolls sideways on narrow screens. Each is the outermost element
// that leaves, with its width and text, so a failure names what to fix. The marks of a chart are its
// own affair, but its words are read like any others, and none of them can wrap.
const overflow = (cdp) => run(cdp, () => {
  const vw = document.documentElement.clientWidth;
  const leaves = (el) => {
    const r = el.getBoundingClientRect();
    return (r.width > 0 || r.height > 0) && (r.right > vw + 0.5 || r.left < -0.5);
  };
  const out = [];
  for (const el of document.querySelectorAll("body *")) {
    const word = el.localName === "text";
    if (el.closest(".scroll, .skip, thead, script, style, noscript, #section-links") || (el.closest("svg") && !word) || !leaves(el)) continue;
    if (!word && el.parentElement !== document.body && leaves(el.parentElement)) continue;
    const r = el.getBoundingClientRect();
    out.push(`${el.tagName.toLowerCase()}#${el.id}.${(el.getAttribute("class") ?? "").split(" ")[0]} ${Math.round(r.left)}..${Math.round(r.right)} (${Math.round(r.width)} wide) "${el.textContent.trim().slice(0, 30)}"`);
  }
  return { vw, page: document.documentElement.scrollWidth, out: out.slice(0, 8) };
});
// Words of a chart that run into each other, as two labels with too little room between them do.
const tangled = (cdp) => run(cdp, () => [...document.querySelectorAll(".plot svg")].flatMap((svg) => {
  const words = [...svg.querySelectorAll("text")].map((n) => [n.textContent, n.getBoundingClientRect()]);
  return words.flatMap(([a, r], i) => words.slice(i + 1).filter(([, q]) => r.left < q.right && q.left < r.right && r.top < q.bottom && q.top < r.bottom).map(([b]) => `${a} / ${b}`));
}));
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
// The page threw nothing, broke no policy of its own, drew only words as words, and asked for nothing but itself and
// what is allowed: on opening, that is nothing at all.
async function clean(cdp, problems, logged, requests, allowed = []) {
  assert.deepEqual(problems, [], "the page threw");
  // A list of nodes, or a value that is missing, put where words go is drawn as one of these.
  assert.deepEqual((await run(cdp, () => document.getElementById("main").textContent)).match(/\[object \w+\]|\bundefined\b|\bNaN\b/g), null, "something that is not words was drawn as words");
  assert.deepEqual(await run(cdp, () => window.__violations), [], "the page broke its own policy");
  assert.deepEqual(logged.filter((l) => /Content Security Policy|Refused|Trusted Type/i.test(l)), []);
  const outside = requests.filter((r) => !allowed.some((a) => r.url.startsWith(a)) && r.url !== requests[0].url);
  assert.deepEqual(outside.map((r) => r.url), [], "the page asked for something it should not");
}
// ---------- what the page asked and says, read back from it
const quiet = (ms = 400) => new Promise((resolve) => setTimeout(resolve, ms));
const flightOf = (cdp) => run(cdp, () => JSON.parse(JSON.stringify(window.__flight)));
const textOf = (cdp, id) => run(cdp, (i) => document.getElementById(i).textContent, id);
const scopeOf = (cdp) => textOf(cdp, "scope");
// The statement of what the totals cover, as every block of totals repeats it: [the block, its words].
const coversOf = (cdp) => run(cdp, () => [...document.querySelectorAll(".covers")].map((p) => [p.closest("section").id, p.textContent]));
const COVERAGE = "Coverage: the whole kept history when this page was read. Run attempts published since are not included.";
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// The notice over the report when a question failed, or null when there is none.
const noticeOf = (cdp) => run(cdp, () => {
  const box = document.getElementById("notice");
  return box.hidden ? null : { words: box.querySelector("p").textContent, act: box.querySelector("button, a").textContent, href: box.querySelector("a")?.getAttribute("href") ?? null };
});
// The pages above the list as drawn: each step and number, with what it links to (null for one that is no link).
const pagerOf = (cdp, id = "pager") => run(cdp, (i) => {
  const nav = document.getElementById(i);
  return nav.hidden ? null : [...nav.querySelectorAll(".step, .page")].map((p) => [p.textContent, p.getAttribute("href")]);
}, id);
const go = async (cdp, name, id = "pager") => {
  const hand = await press(cdp, `#${id} a[data-go="${name}"]`);
  await answered(cdp);
  return hand;
};
// The step a second press in the same place would take, or null when something else is there now.
const stepAt = (cdp, { x, y }) => run(cdp, (px, py) => document.elementFromPoint(px, py)?.closest(".pager a")?.dataset.go ?? null, x, y);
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
// Cost cells as drawn: each figure behind the name of its rate with its exact amount, in order, or one alone with no
// rate named, and the mark of an amount kept as it was published. costsIn is what a run's cell should hold.
const costsOf = (cdp, selector) => run(cdp, (s) => [...document.querySelectorAll(s)].map((td) => [
  [...td.querySelectorAll(".over, .pre")].map((n) => [n.querySelector(".at").textContent, Number(n.dataset.micros)]),
  td.querySelector(":scope > .num")?.title.match(/^([0-9,]+) millionths/)?.[1].replaceAll(",", "") ?? null, td.querySelector(".kept")?.textContent ?? null,
]), selector);
const costsIn = (r) => {
  const over = overageOf(r);
  const priced = isMeasured(r) && r.cost.priced_ms > 0;
  return [over === null ? [] : [["overage", over], ["prepaid", r.cost.usd_micros]], over === null && priced ? String(r.cost.usd_micros) : null, over === null && priced && !r.breakdown ? "as published" : null];
};
// The estimate as the head draws it: each figure shown, in order, with the rate named beside it, its exact amount, and
// whether it is the big one.
const tileOf = (cdp) => run(cdp, () => [...document.querySelectorAll("#cost-tile .figure")].filter((p) => p.getClientRects().length).map((p) => {
  const n = p.querySelector("[data-micros]");
  return [[...p.children].filter((c) => c.getClientRects().length).map((c) => c.textContent), Number(n.dataset.micros), n.classList.contains("big")];
}));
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
// The README badge's figure as drawn: which case the page says it is, the plate's words, the figure with its exact value,
// what it covers, and the reasons under it. Null where the page says nothing of the badge.
const badgeOf = (cdp) => run(cdp, () => {
  const box = document.getElementById("reading");
  if (box.hidden) return null;
  const figure = document.getElementById("reading-saved");
  return {
    state: box.dataset.state, plate: [...box.querySelectorAll(".plaque h2, .plaque p")].map((n) => n.textContent), figure: box.querySelector(".read-fig").textContent,
    ms: figure?.dataset.ms ?? null, title: figure?.title ?? null, of: box.querySelector(".read-of")?.textContent ?? null, why: box.querySelector(".read-why").textContent,
  };
});
const WHOLE = "over the whole repository, with Stoop's own overhead taken off. The filters below do not change it.";
// The current figure over the runs of live and private: the README badge's number and nothing an attempt published.
const CURRENT_DRAWN = {
  state: "current", plate: ["README badge", "Current as of 20 Dec 2026, 11:59 UTC"], figure: "1d, 21h, 12m", ms: "162779999", title: "162,779,999 ms", of: "saved, net, in the last 30 UTC days",
  why: `Across 512 CI jobs that reported to Stoop Metrics from 21 Nov to 20 Dec 2026, ${WHOLE}`,
};
const NET = /\bnet\b/i;
const NO_FILTERS = "No filters: all branches and workflows.";
const plain = (status, body) => ({ status, headers: { "content-type": "text/plain" }, body });
const PATH = `/${REPO}`;

test("the Go presenter and the mirror this test falls back on make the same page", { skip: !rendered && "no Go toolchain here can build the collector offline" }, () => {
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

test("the mock service these tests ask answers every question as the Go rollup does", { skip: !rendered && "no Go toolchain here can build the collector offline" }, () => {
  assert.deepEqual(Object.keys(rendered.views).sort(), Object.keys(QUESTIONS).sort());
  for (const [name, { repo, mode, rows, provider, query: { overage, ...query } }] of Object.entries(QUESTIONS)) {
    // The Go side of this comparison is not asked which branch names it lacked, so it counts none.
    assert.deepEqual(rendered.views[name], { ...reportBackend({ repo, mode, rows, now: NOW_S, provider }).view(query, overage), unlabeled: 0 }, name);
    assert.equal(Object.hasOwn(rendered.views[name].summary.all, "overage"), overage && rendered.views[name].summary.all.classes.some((c) => OVERAGE[c.class]), `${name}: overage only where it was asked for, and where there is Namespace time`);
  }
});

test("the first answer draws the whole report, and the page asks for nothing", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  await quiet();
  await clean(cdp, problems, logged, requests);
  assert.equal(requests.length, 1, "the page itself, and no other request");
  assert.deepEqual(await flightOf(cdp), { now: 0, most: 0, asked: [] });
  // The page was sent the newest twenty runs and no more, and every figure is of all 124.
  assert.equal(await run(cdp, () => JSON.parse(document.getElementById("stoop-data").textContent).rows.length), PAGE);
  assert.deepEqual(await keysShown(cdp), paged(SORTED).map(keyOf));
  assert.ok(realized(ALL) !== realized(paged(SORTED)));
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(ALL));
  assert.equal(await run(cdp, () => document.querySelectorAll("#table-days tbody tr").length), new Set(ALL.map((r) => utcDay(r.run.started_at))).size);
  const scope = await scopeOf(cdp);
  assert.match(scope, new RegExp(`^124 run attempts started from .+ to .+ 2026 \\(UTC\\)\\. ${escapeRe(NO_FILTERS)} ${escapeRe(COVERAGE)} Gross: Stoop's own checking, restoring and replay time is not taken off\\.`));
  assert.ok(untimedOf(ALL) > 1 && scope.endsWith(` ${untimedOf(ALL)} commands without both timings are left out of the totals; the rest of each run still counts.`), scope);
  // The estimated cost is the sum of the published costs; version 1 records are left out.
  assert.ok(ALL.some((r) => r.v === 1) && costMicros(ALL) > 0);
  assert.equal(await microsOf(cdp, "#cost"), costMicros(ALL));
  assert.equal(await microsOf(cdp, ".tally [data-metric='cost-usd-micros']"), costMicros(ALL));
  assert.equal(await exactOf(cdp, ".tally [data-metric='unpriced-ms']"), unpricedMs(ALL));
  assert.match(await textOf(cdp, "cost"), /^\$[0-9,]+\.[0-9]{2,4}$/);
  assert.match(await textOf(cdp, "cost-note"), /^for [0-9]+% of Saved; the rest is not priced\. Both include \$[0-9]+\.[0-9]{2} with no runner size recorded, kept as published\.$/);
  // The same with Namespace at overage rates stands before it, with nothing asked for and no choice made.
  assert.ok(overMicros(ALL) > costMicros(ALL) && legacyMicros(ALL) > 0);
  for (const at of ["#cost-overage", ".tally [data-metric='cost-overage-usd-micros']", "#pricing-overage"]) assert.equal(await microsOf(cdp, at), overMicros(ALL), at);
  // Needs attention: evidence gaps, or saved time with no rate at all; partly priced runs are routine.
  assert.equal(await textOf(cdp, "attention"), String(ALL.filter((r) => gappy(r) || dark(r)).length));
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#attention-list a")].map((a) => a.getAttribute("href"))),
    ["#ledger?gaps=1", ...(ALL.some(interrupted) ? ["#ledger?interrupted=1"] : []), "#ledger?unpriced=1"]);
  // No run here goes wholly unpriced, so the note names only the gaps; partly priced time is listed apart.
  assert.equal(ALL.filter(dark).length, 0);
  assert.equal(await textOf(cdp, "attention-note"), "of 124 runs: evidence gaps");
  // Full and Ran: the summed pairs of every record that carries them, on one scale.
  assert.ok(compared(ALL).length && compared(ALL).length < ALL.length);
  assert.equal(await msOf(cdp, "#cmp-full"), sumOf(ALL, "without_ms"));
  assert.equal(await msOf(cdp, "#cmp-ran"), sumOf(ALL, "with_ms"));
  // Saved is exactly Full minus Ran, the one time figure in the headline.
  assert.equal(await msOf(cdp, "#saved"), sumOf(ALL, "without_ms") - sumOf(ALL, "with_ms"));
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#compare .pl")].map((l) => l.textContent)), ["Full", "Ran", "Saved"]);
  const widths = await run(cdp, () => [...document.querySelectorAll("#compare .pf")].map((f) => Math.round(f.getBoundingClientRect().width)));
  assert.ok(widths[0] > widths[1] && widths[1] > 0, `common scale: ${widths}`);
  assert.equal(await textOf(cdp, "cmp-cover"),
    `${fmtN(sumOf(ALL, "matched"))} of ${fmtN(sumOf(ALL, "matched") + sumOf(ALL, "unmatched"))} commands paired; ${ALL.length - compared(ALL).length} older runs left out`);
  assert.match(await textOf(cdp, "cmp-pct"), /^[0-9<>]+% of Full$/);
  const part = (key) => measured(ALL).reduce((a, r) => a + r.savings[key], 0);
  for (const [metric, ms] of [["full-ms", sumOf(ALL, "without_ms")], ["ran-ms", sumOf(ALL, "with_ms")], ["saved-ms", realized(ALL)], ["stooped-ms", part("post_launch_ms")], ["not-launched-ms", part("planner_ms")]]) {
    assert.equal(await exactOf(cdp, `.tally [data-metric='${metric}']`), ms, metric);
  }
  // No second time figure competes with Saved, and none of the older labels remain: what Stoop left out is stooped,
  // and what ran is Ran, wherever a reader looks.
  assert.equal(await run(cdp, () => document.querySelectorAll("#tiles .big").length), 2);
  const said = await run(cdp, () => [...document.getElementById("main").children].filter((s) => s.id !== "method")
    .flatMap((s) => [s.innerText, ...[...s.querySelectorAll("[title], [aria-label]")].map((n) => `${n.title ?? ""} ${n.getAttribute("aria-label") ?? ""}`)]).join(" "));
  assert.doesNotMatch(said, /without stoop|with stoop|time avoided|\b(before|after) jobs\b/i);
  assert.doesNotMatch(said, /\bskip(s|ped|ping)?\b/i);
  assert.match(said, /Commands stooped/);
  // Every outside link is GitHub's, for this repository, the stoop site, or one of the two pages the rates come from;
  // every other link stays on this repository's canonical path or in this page.
  const rates = ["https://namespace.so/pricing#shape-unit-minutes", "https://docs.github.com/en/billing/reference/actions-runner-pricing"];
  const hrefs = await run(cdp, () => [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href")));
  for (const href of hrefs) {
    assert.ok(href.startsWith(`https://github.com/${REPO}/`) || href.startsWith("https://stoop.build/") || rates.includes(href) || href === `https://github.com/${REPO}` || href.startsWith("#") || href === `/${REPO}` || href.startsWith(`/${REPO}/`), href);
  }
  for (const href of rates) assert.equal(hrefs.filter((h) => h === href).length, 1, href);
  assert.equal(hrefs.filter((h) => h.startsWith("/github/")).length, 0, "no link takes the prefixed form for an owner that does not need it");
  // Labels arrive as text, never markup.
  assert.ok(paged(SORTED).includes(ALL[120]), "the run with hostile names is listed");
  assert.equal(await run(cdp, () => window.__pwned), undefined);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("img")].map((i) => i.parentElement.className)), ["plate", "perch"], "the page's own two pictures, and none from a label");
  assert.ok(await run(cdp, (h) => [...document.querySelectorAll("#rows .lab")].some((e) => e.textContent.includes(h)), HOSTILE));
  assert.equal(await run(cdp, () => document.getElementById("signout").hidden), true, "a public page offers no sign-out");
  await shot(cdp, "history-desktop");
});

test("a page of runs is one question whose answer takes the place of the last, and no total moves", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  const link = (n) => `#ledger?page=${n}`;
  assert.deepEqual(await pagerOf(cdp), [["Previous", null], ["Page 1", null], ...[2, 3, 4, 5, 6, 7].map((n) => [`Page ${n}`, link(n)]), ["Next", link(2)]]);
  assert.deepEqual(await pagerOf(cdp, "pager-end"), await pagerOf(cdp), "the same steps below the list");
  // Keep hold of everything drawn outside the run list, to tell afterwards that none of it was drawn again.
  await run(cdp, () => {
    window.__drawn = [...document.querySelectorAll("#top *, #overview *, #where *, #trend *, #pricing *, #worth *")].filter((n) => n.localName !== "option");
    window.__words = window.__drawn.map((n) => n.textContent).join("|");
  });
  const still = async (label) => {
    assert.deepEqual(await run(cdp, () => [window.__drawn.every((n) => n.isConnected), window.__drawn.map((n) => n.textContent).join("|") === window.__words]), [true, true], `${label}: nothing outside the runs changed`);
    assert.equal(await exactOf(cdp, "#saved"), realized(ALL), label);
    assert.deepEqual([await microsOf(cdp, "#cost-overage"), await microsOf(cdp, "#cost")], [overMicros(ALL), costMicros(ALL)], label);
  };
  const listed = async (n, label) => {
    assert.deepEqual(await keysShown(cdp), paged(SORTED, n).map(keyOf), `${label}: page ${n} and nothing else`);
    assert.deepEqual(await costsOf(cdp, "#rows tr.run .c-cost"), paged(SORTED, n).map(costsIn), `${label}: each run's own cost, at both rates where it has Namespace time`);
    assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .slot").length), paged(SORTED, n).length, `${label}: its chart`);
    const from = (n - 1) * PAGE + 1;
    assert.match(await textOf(cdp, "ledger-note"), new RegExp(`^Runs ${from} to ${from + paged(SORTED, n).length - 1} of 124, newest first\\.`), label);
    assert.equal(await run(cdp, () => document.querySelector("#pager [aria-current='page']").textContent), `Page ${n}`, label);
    await still(label);
  };
  const focus = () => run(cdp, () => [document.activeElement.dataset.go ?? document.activeElement.id, document.activeElement.closest("nav, section").id]);
  const hand = await go(cdp, "next");
  assert.deepEqual(live.asked(), ["page=2"]);
  assert.equal(await run(cdp, () => location.hash), link(2));
  await listed(2, "next");
  assert.deepEqual(await focus(), ["next", "pager"], "the same step is ready to be taken again");
  assert.equal(await stepAt(cdp, hand), "next", "and still under the pointer that took it");
  await go(cdp, "page-7");
  assert.deepEqual(live.asked(), ["page=2", "page=7"]);
  await listed(7, "a page by its number");
  assert.deepEqual((await pagerOf(cdp)).at(-1), ["Next", null], "nothing follows the last page");
  // From below the list, the same step above it takes the focus, since the page moves up to the runs.
  await go(cdp, "previous", "pager-end");
  await listed(6, "previous, from below the list");
  assert.deepEqual(await focus(), ["previous", "pager"]);
  // The last page has no next step, so focus goes to the line that names the runs listed.
  await go(cdp, "next");
  await listed(7, "next, to the last page");
  assert.deepEqual(await focus(), ["ledger-note", "ledger"]);
  // Back undoes one page at a time, and each is asked for again, once.
  for (const n of [6, 7, 2, 1]) {
    await run(cdp, () => history.back());
    await until(cdp, (p) => document.querySelector("#pager [aria-current='page']").textContent === `Page ${p}`, n);
    await answered(cdp);
    await listed(n, `back to page ${n}`);
  }
  assert.deepEqual(live.asked(), ["page=2", "page=7", "page=6", "page=7", "page=6", "page=7", "page=2", "page=1"]);
  assert.equal((await flightOf(cdp)).most, 1, "never two questions at once");
  assert.deepEqual([...new Set(live.wire.map((w) => w.method))], ["GET"]);
  assert.deepEqual([...new Set(live.wire.map((w) => w.rates))], ["overage"], "every question asks for overage, in a header and never in its address");
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("cancelled partial attempts remain visible without inflating actionable gaps", async () => {
  const { cdp, live } = await openLive("interruptions");
  assert.equal(await textOf(cdp, "attention"), "1");
  assert.match(await textOf(cdp, "attention-list"), /120 cancelled attempts with a partial record; unfinished timings are unknown and left out of Saved/);
  assert.match(await textOf(cdp, "attention-list"), /1 run with evidence gaps/);
  assert.match(await run(cdp, () => document.querySelector("#rows tr.run .c-gaps").textContent), /unverified|not fully read/);
  assert.match(await run(cdp, () => document.querySelectorAll("#rows tr.run")[1].querySelector(".c-gaps").textContent), /Interrupted/);
  const ordered = INTERRUPTED.slice().reverse();
  await press(cdp, '#attention-list a[href="#ledger?interrupted=1"]');
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1&interrupted=1"]);
  assert.deepEqual(await keysShown(cdp), paged(ordered).map(keyOf));
  assert.match(await textOf(cdp, "filtered"), /interrupted attempts.*120 of 121 run attempts/);
  assert.equal(await textOf(cdp, "attention"), "0");
  await go(cdp, "next");
  assert.deepEqual(live.asked(), ["page=1&interrupted=1", "page=2&interrupted=1"]);
  assert.deepEqual(await keysShown(cdp), paged(ordered, 2).map(keyOf));
  await press(cdp, "#f-clear");
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1&interrupted=1", "page=2&interrupted=1", "page=1"]);
  assert.match(await textOf(cdp, "attention-list"), /120 cancelled attempts/);
  await setField(cdp, "#f-gaps", true);
  assert.deepEqual(await keysShown(cdp), [keyOf(INTERRUPTED_GAP)]);
  assert.equal(await textOf(cdp, "attention"), "1");
  assert.doesNotMatch(await textOf(cdp, "attention-list"), /120 cancelled attempts/);
  assert.deepEqual(live.asked(), ["page=1&interrupted=1", "page=2&interrupted=1", "page=1", "page=1&gaps=1"]);
  await setField(cdp, "#f-gaps", false);
  assert.match(await textOf(cdp, "attention-list"), /120 cancelled attempts/);
  await setField(cdp, "#f-source", "branch");
  await press(cdp, '#attention-list a[href="#ledger?source=branch&interrupted=1"]');
  await answered(cdp);
  assert.deepEqual(live.asked().slice(-2), ["page=1&source=branch", "page=1&source=branch&interrupted=1"]);
  assert.deepEqual(await keysShown(cdp), paged(ordered).map(keyOf));
  await press(cdp, "#filtered button");
  await answered(cdp);
  assert.equal(live.asked().at(-1), "page=1");
  assert.equal(await textOf(cdp, "attention"), "1");

  const direct = await openLive("queriedInterruptions", { rows: ROWS.interruptions });
  assert.deepEqual(await keysShown(direct.cdp), paged(ordered, 2).map(keyOf));
  assert.match(await textOf(direct.cdp, "filtered"), /interrupted attempts.*120 of 121 run attempts/);
  assert.deepEqual(direct.live.asked(), []);
  await press(direct.cdp, "#f-clear");
  await answered(direct.cdp);
  assert.deepEqual(direct.live.asked(), ["page=1"]);
  assert.equal(await textOf(direct.cdp, "attention"), "1");

  const single = await open(pages.interruptedRun, runAt(HISTORY, INTERRUPTED[1]));
  assert.equal(await textOf(single.cdp, "attention"), "Interrupted");
  assert.match(await textOf(single.cdp, "attention-list"), /unfinished timings are unknown and left out/);
  assert.doesNotMatch(await textOf(single.cdp, "attention-note"), /timed, matched and priced throughout/);
});

test("a summary from before interruption counts remains readable", async () => {
  const page = report(ALL, { page: 2 });
  const older = (t) => Object.fromEntries(Object.entries(t).filter(([k]) => !["interrupted", "interrupted_unknown"].includes(k)));
  page.summary.all = older(page.summary.all);
  page.summary.last30 = older(page.summary.last30);
  page.summary.days = page.summary.days.map((d) => ({ ...d, totals: older(d.totals) }));
  const { cdp } = await openLive("history", { reply: () => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(page) }) });
  await go(cdp, "next");
  assert.deepEqual(await keysShown(cdp), paged(SORTED, 2).map(keyOf));
  assert.equal(await noticeOf(cdp), null);
});

test("a page past the end is answered with the last one, and the address says so", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history", { url: `${HISTORY}#ledger?page=99` });
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=99"]);
  assert.deepEqual(await keysShown(cdp), paged(SORTED, 7).map(keyOf));
  assert.equal(await run(cdp, () => location.hash), "#ledger?page=7");
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("a run published while the report is open is counted by the next answer, in every figure at once", async () => {
  const rows = [NEWER, ...SORTED];
  const { cdp, live } = await openLive("history", { rows });
  await go(cdp, "next");
  assert.deepEqual(await keysShown(cdp), paged(rows, 2).map(keyOf));
  assert.equal(await exactOf(cdp, "#saved"), realized(rows));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(rows));
  assert.match(await textOf(cdp, "ledger-note"), /^Runs 21 to 40 of 125, newest first\./);
  assert.match(await scopeOf(cdp), /^125 run attempts started /);
  assert.deepEqual(live.asked(), ["page=2"]);
});

test("each filter is one question for the service, and its answer changes every figure and the list together", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  const questions = [];
  const kinds = new Set();
  const expect = async (rows, question) => {
    questions.push(question);
    assert.deepEqual(live.asked(), questions);
    assert.equal(await run(cdp, () => document.getElementById("saved").dataset.ms), measured(rows).length ? String(realized(rows)) : "", `${question}: figure`);
    assert.equal(await microsOf(cdp, ".tally [data-metric='cost-usd-micros']"), costMicros(rows), `${question}: cost`);
    // Overage goes with the Namespace time in view: a choice that leaves none has the published estimate alone.
    const over = rows.some((r) => overageOf(r) !== null);
    kinds.add(over);
    assert.deepEqual((await tileOf(cdp)).map(([, micros]) => micros), over ? [overMicros(rows), costMicros(rows)] : [costMicros(rows)], `${question}: the estimates`);
    for (const at of [".tally [data-metric='cost-overage-usd-micros']", "#pricing-overage"]) assert.equal((await microsOf(cdp, at)) ?? null, over ? overMicros(rows) : null, `${question}: ${at}`);
    assert.deepEqual(await keysShown(cdp), paged(rows).map(keyOf), `${question}: the first page of the ones that match, across everything kept`);
    assert.equal(await run(cdp, () => document.querySelectorAll("#plot-runs .slot").length), Math.min(PAGE, rows.length), `${question}: chart`);
    assert.match(await scopeOf(cdp), rows.length === ALL.length ? /^124 run attempts started / : new RegExp(`^${rows.length} of 124 run attempts match the filters, started `), question);
  };
  const of = (fn) => SORTED.filter(fn);
  await setField(cdp, "#f-source", "pull_request");
  await expect(of((r) => r.run.ref_kind === "pull_request"), "page=1&source=pull_request");
  await setField(cdp, "#f-source", "merge_queue");
  await expect(of((r) => r.run.ref_kind === "merge_queue"), "page=1&source=merge_queue");
  // Filters hold together: the next one narrows what the last one left.
  await setField(cdp, "#f-workflow", "202");
  await expect(of((r) => r.run.ref_kind === "merge_queue" && r.run.workflow_id === 202), "page=1&source=merge_queue&workflow=202");
  await setField(cdp, "#f-source", "all");
  await expect(of((r) => r.run.workflow_id === 202), "page=1&workflow=202");
  await setField(cdp, "#f-workflow", "all");
  await expect(SORTED, "page=1");
  await setField(cdp, "#f-gaps", true);
  await expect(of(gappy), "page=1&gaps=1");
  await setField(cdp, "#f-gaps", false);
  await expect(SORTED, "page=1");
  await setField(cdp, "#f-unpriced", true);
  await expect(of((r) => isMeasured(r) && r.cost.unpriced_ms > 0), "page=1&unpriced=1");
  assert.equal(await run(cdp, () => location.hash), "#overview?unpriced=1");
  await setField(cdp, "#f-unpriced", false);
  await expect(SORTED, "page=1");
  // Paging holds a filter, and a new choice starts from the first page of its own answer.
  const pulls = of((r) => r.run.ref_kind === "pull_request");
  assert.ok(pulls.length > PAGE);
  await setField(cdp, "#f-source", "pull_request");
  await expect(pulls, "page=1&source=pull_request");
  await go(cdp, "next");
  questions.push("page=2&source=pull_request");
  assert.deepEqual(live.asked(), questions);
  assert.deepEqual(await keysShown(cdp), paged(pulls, 2).map(keyOf));
  await press(cdp, "#f-clear");
  await answered(cdp);
  await expect(SORTED, "page=1");
  assert.equal(kinds.size, 2, "the choices left views with Namespace time and one without");
  // Back undoes one choice at a time, whichever control made it.
  const back = async (source, page) => {
    await run(cdp, () => history.back());
    await until(cdp, (s, p) => document.getElementById("f-source").value === s && document.querySelector("#pager [aria-current='page']").textContent === `Page ${p}`, source, page);
    await answered(cdp);
  };
  await back("pull_request", 2);
  assert.deepEqual(await keysShown(cdp), paged(pulls, 2).map(keyOf));
  await back("pull_request", 1);
  await back("all", 1);
  assert.deepEqual(live.asked().slice(questions.length), ["page=2&source=pull_request", "page=1&source=pull_request", "page=1"]);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("a search reaches every run kept, whichever page it is on, and travels in a header", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  // A run far from the first page, by each thing a search can name.
  const far = SORTED[70];
  assert.ok(!paged(SORTED).includes(far));
  for (const text of [far.run.head_sha.slice(0, 8), String(far.run.id), far.branch, `#${SORTED.find((r, i) => i > 60 && r.run.pr_number !== null).run.pr_number}`]) {
    const want = searched(SORTED, text);
    assert.ok(want.length > 0 && want.some((r) => !paged(SORTED).includes(r)), text);
    await setField(cdp, "#f-query", text);
    assert.deepEqual(await keysShown(cdp), paged(want).map(keyOf), text);
    assert.equal(await run(cdp, () => document.getElementById("saved").dataset.ms), measured(want).length ? String(realized(want)) : "", text);
    // The words are in the header and nowhere in the address asked, since they can name a private branch.
    const last = live.wire.at(-1);
    assert.equal(last.search, encodeURIComponent(text));
    assert.equal(last.url, `${HISTORY}/data.json?view=report&page=1`);
  }
  assert.equal(live.wire.length, 4, "one question for each search");
  // An empty search is the whole report again.
  await setField(cdp, "#f-query", "");
  assert.deepEqual(live.asked().slice(4), ["page=1"]);
  assert.equal(live.wire.at(-1).search, null);
  assert.deepEqual(await keysShown(cdp), paged(SORTED).map(keyOf));
  // Characters an address cannot hold, and ones that mean something in it, arrive as they were typed.
  await setField(cdp, "#f-query", "féature/+&=%20 日本");
  assert.deepEqual(live.asked().slice(5), ["page=1 search:féature/+&=%20 日本"]);
  assert.equal(await run(cdp, () => new URLSearchParams(location.hash.split("?")[1]).get("q")), "féature/+&=%20 日本");
  // Nothing matches: the page says so, and shows no saving and no price rather than zeros.
  assert.equal(await run(cdp, () => document.getElementById("empty").hidden), false);
  assert.deepEqual(await run(cdp, () => ["saved", "saved-note", "cost", "cost-note", "attention", "attention-note"].map((id) => document.getElementById(id).textContent)),
    ["Not measured", "no run attempt matches the filters", "Not measured", "no run attempt matches the filters", "No runs", "no run attempt matches the filters"]);
  assert.doesNotMatch(await run(cdp, () => ["top", "where", "trend", "pricing", "worth", "ledger"].map((id) => document.getElementById(id).innerText).join(" ")), /\b0 s\b|\$0\.00(?!\d)|\b0\s*kWh\b|\b0 jobs\b/);
  assert.equal(await textOf(cdp, "ledger-note"), "No runs to list.");
  await press(cdp, "#empty button");
  await answered(cdp);
  assert.deepEqual(await keysShown(cdp), paged(SORTED).map(keyOf));
  assert.deepEqual(await run(cdp, () => document.activeElement.id), "ledger-note", "the button is gone, so focus goes to the line that names the runs");
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("typing asks for nothing until it is searched for, and keeps its place while an answer arrives", async () => {
  const { cdp, live, problems } = await openLive("history", { hold: true });
  const type = (text) => run(cdp, (t) => {
    const q = document.getElementById("f-query");
    q.focus();
    q.value = t;
    q.dispatchEvent(new Event("input", { bubbles: true }));
  }, text);
  const strong = () => run(cdp, () => document.getElementById("f-search").classList.contains("strong"));
  assert.equal(await strong(), false);
  // A question is on its way when the reader starts typing. Its answer leaves the field, the words and the caret alone.
  await run(cdp, () => {
    const box = document.getElementById("f-gaps");
    box.checked = true;
    box.dispatchEvent(new Event("change", { bubbles: true }));
  });
  await type("feature");
  await run(cdp, () => document.getElementById("f-query").setSelectionRange(2, 5));
  assert.equal(await strong(), true, "the button that searches stands out while there is something to search for");
  await run(cdp, () => window.__release());
  await answered(cdp);
  assert.deepEqual(await run(cdp, () => [document.activeElement.id, document.activeElement.value, document.activeElement.selectionStart, document.activeElement.selectionEnd]), ["f-query", "feature", 2, 5]);
  assert.deepEqual(live.asked(), ["page=1&gaps=1"], "typing asked for nothing");
  // Its button searches as Enter does, and holds the filter already there.
  await press(cdp, "#f-search");
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1&gaps=1", "page=1&gaps=1 search:feature"]);
  assert.deepEqual(await keysShown(cdp), paged(searched(SORTED, "feature").filter(gappy)).map(keyOf));
  assert.equal(await strong(), false);
  // Searching for the same words again asks for nothing new.
  await press(cdp, "#f-search");
  await quiet(200);
  assert.equal(live.wire.length, 2);
  // The field's own cross empties it and reports a search of nothing.
  await run(cdp, () => {
    const q = document.getElementById("f-query");
    q.value = "";
    q.dispatchEvent(new Event("search", { bubbles: true }));
  });
  await answered(cdp);
  assert.deepEqual(live.asked().slice(2), ["page=1&gaps=1"]);
  assert.deepEqual(problems, []);
});

test("a search GitHub cannot fully answer lists what it knows, and says how many runs it could not check", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("unnamed");
  const nameless = UNNAMED.filter((r) => r.branch === null);
  assert.equal(nameless.length, 4);
  // With no search there is nothing partial: every run counts, and only the branch breakdown says what it cannot split.
  assert.equal(await run(cdp, () => document.getElementById("partial").hidden), true);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.match(await scopeOf(cdp), new RegExp(escapeRe(COVERAGE)));
  assert.equal(await textOf(cdp, "branch-cover"), "GitHub gave a branch name for 120 of the 124 run attempts in view, so pushes without one are not on a line here.");
  await setField(cdp, "#f-query", "main");
  const want = searched(UNNAMED, "main");
  assert.ok(want.length > 0);
  assert.deepEqual(await keysShown(cdp), paged(want).map(keyOf), "the runs known to match are listed");
  assert.equal(await textOf(cdp, "partial"), "Partial branch search. A search also looks in branch names, which GitHub gives the page as it is read. It gave none for 4 run attempts, so any of them may match and not be listed or counted here. Their reports are kept, and count again when the search is cleared.");
  // Every block of totals says so too, in the place where it says how far it reaches.
  const covers = await coversOf(cdp);
  assert.deepEqual(covers.map(([block]) => block), ["overview", "where", "trend", "pricing", "worth"]);
  for (const words of [await scopeOf(cdp), ...covers.map(([, w]) => w)]) assert.match(words, / Coverage: partial for this search\. 4 run attempts could not be checked by branch name and may be missing here\./);
  assert.match(await run(cdp, () => document.querySelector("#filtered p").textContent), /^Filtered: “main”\. \d+ of 124 run attempts, a partial branch search\.$/);
  await shot(cdp, "history-partial-search");
  await press(cdp, "#filtered button");
  await answered(cdp);
  assert.equal(await run(cdp, () => document.getElementById("partial").hidden), true);
  assert.match(await scopeOf(cdp), new RegExp(escapeRe(COVERAGE)));
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("the list is put in order by the service, by cost, by Saved and by date, either way round", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  assert.equal(await run(cdp, () => document.querySelectorAll("#s-price, [id^='s-price']").length), 0, "the cost needs no input");
  // Unknown is never in with the zeros: a run with nothing measured, or nothing priced, is below every other. The rest
  // go by the figure that leads, the overage one, which is not the order their published amounts are in.
  const published = (r) => (isMeasured(r) && (r.cost.priced_ms > 0 || (r.savings.realized_ms === 0 && !r.savings.unknown)) ? r.cost.usd_micros : -1);
  const worth = (r) => overageOf(r) ?? published(r);
  const saved = (r) => (isMeasured(r) ? r.savings.realized_ms : -1);
  const by = (value, way) => SORTED.slice().sort((a, b) => way * (value(a) - value(b)) || newest(a, b));
  for (const n of [1, 2]) assert.notDeepEqual(paged(by(worth, -1), n).map(keyOf), paged(by(published, -1), n).map(keyOf), `page ${n} tells the two orders apart`);
  const sorted = (col) => run(cdp, (c) => [...document.querySelectorAll("#runs th")].filter((th) => th.hasAttribute("aria-sort")).map((th) => [th.className, th.getAttribute("aria-sort")]).filter(([, v]) => v !== "none").concat([[c, document.getElementById("ledger-note").textContent]]), col);
  for (const [key, question, rows, col, way, words] of [
    ["cost", "page=1&sort=cost", by(worth, -1), "c-cost", "descending", "highest estimated cost at overage rates first"],
    ["cost", "page=1&sort=cost&dir=asc", by(worth, 1), "c-cost", "ascending", "lowest estimated cost at overage rates first, after runs with none"],
    ["saved", "page=1&sort=saved", by(saved, -1), "c-saved", "descending", "most saved first"],
    ["saved", "page=1&sort=saved&dir=asc", by(saved, 1), "c-saved", "ascending", "least saved first, after runs not measured"],
    ["started", "page=1", SORTED, "c-when", "descending", "newest first"],
    ["started", "page=1&dir=asc", SORTED.slice().reverse(), "c-when", "ascending", "oldest first"],
  ]) {
    await press(cdp, `#runs .sort[data-sort='${key}']`);
    await answered(cdp);
    assert.equal(live.asked().at(-1), question);
    assert.deepEqual(await keysShown(cdp), paged(rows).map(keyOf), question);
    const [head, note] = await sorted(col);
    assert.deepEqual(head, [col, way], question);
    assert.ok(note[1].startsWith(`Runs 1 to 20 of 124, ${words}. `), note[1]);
    assert.deepEqual([await microsOf(cdp, "#cost-overage"), await microsOf(cdp, "#cost")], [overMicros(ALL), costMicros(ALL)], "order changes no total");
    assert.equal(await run(cdp, () => document.activeElement.dataset.sort), key, "focus stays on the heading");
  }
  assert.equal(live.wire.length, 6);
  // The next page is of the same order.
  await go(cdp, "next");
  assert.equal(live.asked().at(-1), "page=2&dir=asc");
  assert.deepEqual(await keysShown(cdp), paged(SORTED.slice().reverse(), 2).map(keyOf));
  // So is the cost's, from the last run of one page to the first of the next.
  await press(cdp, "#runs .sort[data-sort='cost']");
  await answered(cdp);
  await go(cdp, "next");
  assert.deepEqual(live.asked().slice(-2), ["page=1&sort=cost", "page=2&sort=cost"]);
  assert.deepEqual(await keysShown(cdp), paged(by(worth, -1), 2).map(keyOf));
  assert.deepEqual(await costsOf(cdp, "#rows tr.run .c-cost"), paged(by(worth, -1), 2).map(costsIn));
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("the strip reaches every section and marks the one in view", async () => {
  const { cdp, problems, logged, requests } = await open(pages.history);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#section-links a")].map((a) => [a.textContent, a.getAttribute("href")])), [
    ["Overview", "#overview"], ["Where", "#where"], ["Over time", "#trend"], ["Runs", "#ledger"], ["Cost", "#pricing"], ["Energy", "#worth"], ["How it's counted", "#method"],
  ]);
  assert.equal(await run(cdp, () => document.getElementById("back").hidden), true, "the report has no way back to itself");
  assert.equal(await run(cdp, () => document.getElementById("crumb-repo").getAttribute("aria-current")), "page");
  for (const [id, label] of [["ledger", "Runs"], ["where", "Where"], ["pricing", "Cost"], ["trend", "Over time"]]) {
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
  // Moving through the report asks for nothing.
  await clean(cdp, problems, logged, requests);
});

test("a breakdown line opens only its runs, and Back undoes it", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  const queue = SORTED.filter((r) => r.run.ref_kind === "merge_queue");
  const lineOf = (sel, text) => run(cdp, (s, t) => {
    const a = [...document.querySelectorAll(`${s} a.drill`)].find((x) => x.textContent === t);
    const tr = a.closest("tr");
    return { href: a.getAttribute("href"), runs: tr.children[1].textContent, ms: Number(tr.querySelector("td:last-child .num").title.replace(/[^0-9]/g, "")) };
  }, sel, text);
  // Every source line adds up from all the runs kept, and the lines together make the total.
  let total = 0;
  for (const [kind, label] of [["pull_request", "Pull requests"], ["merge_queue", "Merge queue"], ["branch", "Branches"], ["tag", "Tags"], ["other", "Other"]]) {
    const rows = ALL.filter((r) => r.run.ref_kind === kind);
    if (!measured(rows).length) continue;
    const line = await lineOf("#by-source", label);
    assert.deepEqual(line, { href: `#ledger?source=${kind}`, runs: String(rows.length), ms: realized(rows) }, label);
    total += line.ms;
  }
  assert.equal(total, realized(ALL));
  await press(cdp, "#by-source a[href='#ledger?source=merge_queue']");
  await answered(cdp);
  assert.equal(await run(cdp, () => document.getElementById("f-source").value), "merge_queue");
  assert.deepEqual(await keysShown(cdp), paged(queue).map(keyOf));
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  assert.equal(await exactOf(cdp, ".tally .total .amt"), realized(queue));
  assert.equal(await run(cdp, () => location.hash), "#ledger?source=merge_queue");
  assert.equal(await run(cdp, () => document.querySelector("#filtered p").textContent), `Filtered: Merge queue. ${queue.length} of 124 run attempts.`);
  // The link led to the runs, so focus follows it there, to the line that says which these are.
  assert.equal(await run(cdp, () => document.activeElement.id), "ledger-note");
  // A workflow line from here keeps the source already held.
  const wf = queue.find((r) => isMeasured(r)).run.workflow_id;
  const both = queue.filter((r) => r.run.workflow_id === wf);
  await press(cdp, `#by-workflow a[href='#ledger?source=merge_queue&workflow=${wf}']`);
  await answered(cdp);
  assert.equal(await run(cdp, () => document.getElementById("f-workflow").value), String(wf));
  assert.deepEqual(await keysShown(cdp), paged(both).map(keyOf));
  // Back undoes one step at a time, and Forward takes it again.
  const step = async (way, source, workflow) => {
    await run(cdp, (w) => history[w](), way);
    await until(cdp, (s, w) => document.getElementById("f-source").value === s && document.getElementById("f-workflow").value === w, source, workflow);
    await answered(cdp);
  };
  await step("back", "merge_queue", "all");
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  await step("back", "all", "all");
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.equal(await run(cdp, () => document.getElementById("filtered").hidden), true);
  await step("forward", "merge_queue", "all");
  assert.equal(await exactOf(cdp, "#saved"), realized(queue));
  // The strip's own button clears every filter and keeps the reader where they are.
  await press(cdp, "#filtered button");
  await answered(cdp);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.equal(await run(cdp, () => location.hash), "#ledger");
  assert.deepEqual(await keysShown(cdp), paged(SORTED).map(keyOf));
  assert.deepEqual(live.asked(), ["page=1&source=merge_queue", `page=1&source=merge_queue&workflow=${wf}`, "page=1&source=merge_queue", "page=1", "page=1&source=merge_queue", "page=1"], "one question for each step");
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("pull requests carry their merge queue runs into one line, and one step finds the rest of them on any page", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  const byPr = Map.groupBy(SORTED.filter((r) => r.run.pr_number !== null), (r) => r.run.pr_number);
  const lines = await run(cdp, () => [...document.querySelectorAll("#by-pr tbody tr")].map((tr) => ({
    pr: tr.querySelector("a.drill").textContent, href: tr.querySelector("a.drill").getAttribute("href"), gh: tr.querySelector("a.ext").getAttribute("href"),
    runs: tr.children[1].textContent, ms: Number(tr.querySelector("td:last-child .num").title.replace(/[^0-9]/g, "")), sub: tr.querySelector("th .sub").textContent,
  })));
  assert.equal(lines.length, 8);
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
  assert.deepEqual(lines.map((l) => l.ms), lines.map((l) => l.ms).slice().sort((a, b) => b - a), "most saved first");
  assert.equal(await run(cdp, () => document.querySelector("#by-pr .more-note").textContent), `${byPr.size - 8} more in view, with less saved or none measured.`);
  // An opened run leads to the rest of its pull request, queue runs included, though other pages hold them.
  const pick = [...byPr.values()].find((rows) => paged(SORTED).includes(rows[0]) && rows.some((r) => !paged(SORTED).includes(r)));
  assert.ok(pick, "the fixtures hold a pull request with runs on the first page and on another");
  await press(cdp, `#rows tr.run[data-key="${keyOf(pick[0])}"] .toggle`);
  const n = pick[0].run.pr_number;
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("tr.detail .related a")].map((a) => [a.textContent, a.getAttribute("href")])), [
    [`Every kept run of pull request #${n}, merge queue included`, `#ledger?q=%23${n}`], [`Every kept attempt of run ${pick[0].run.id}`, `#ledger?q=${pick[0].run.id}`],
  ]);
  assert.equal(live.wire.length, 0, "opening a run asks for nothing");
  await press(cdp, "tr.detail .related a.drill");
  await answered(cdp);
  assert.deepEqual(live.asked(), [`page=1 search:#${n}`]);
  const found = searched(SORTED, `#${n}`);
  assert.ok(pick.every((r) => found.includes(r)));
  assert.deepEqual(await keysShown(cdp), paged(found).map(keyOf));
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("an address with a choice in its fragment asks for it once, and says so while it waits", async () => {
  const want = SORTED.filter((r) => r.run.ref_kind === "pull_request" && gappy(r));
  const { cdp, live, problems, logged, requests } = await openLive("history", { url: `${HISTORY}#ledger?source=pull_request&gaps=1`, hold: true });
  // Until the answer comes, the figures drawn are the whole report's and say so, while the controls show what was asked.
  assert.deepEqual(await run(cdp, () => [document.getElementById("f-source").value, document.getElementById("f-gaps").checked, document.getElementById("main").dataset.asking]), ["pull_request", true, "all"]);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.match(await scopeOf(cdp), new RegExp(escapeRe(NO_FILTERS)));
  assert.deepEqual(await run(cdp, () => ["top", "ledger"].map((id) => document.getElementById(id).getAttribute("aria-busy"))), ["true", "true"]);
  assert.equal(await textOf(cdp, "said"), "Loading the report with those filters.");
  await run(cdp, () => window.__release());
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1&source=pull_request&gaps=1"]);
  assert.deepEqual(await keysShown(cdp), paged(want).map(keyOf));
  assert.equal(await exactOf(cdp, "#saved"), realized(want));
  assert.deepEqual(await run(cdp, () => ["top", "ledger"].map((id) => document.getElementById(id).getAttribute("aria-busy"))), ["false", "false"]);
  assert.equal(await textOf(cdp, "said"), `Runs 1 to ${Math.min(PAGE, want.length)} of ${want.length}, filtered: Pull requests, with evidence gaps.`);
  // The section stops just below the strip, which now names the filters, with its heading uncovered.
  await until(cdp, () => {
    const gap = document.querySelector("#ledger h2").getBoundingClientRect().top - document.getElementById("strip").getBoundingClientRect().bottom;
    return gap >= 0 && gap < 90;
  });
  await clean(cdp, problems, logged, requests, live.allowed);
  // A link kept from before the pages were numbered still finds its pull request.
  const pr = SORTED.find((r) => r.run.pr_number !== null).run.pr_number;
  const old = await openLive("history", { url: `${HISTORY}#ledger?q=%23${pr}` });
  await answered(old.cdp);
  assert.deepEqual(old.live.asked(), [`page=1 search:#${pr}`]);
  assert.deepEqual(await keysShown(old.cdp), paged(searched(SORTED, `#${pr}`)).map(keyOf));
  // Values outside the closed lists are dropped, so what is left is the report as it opens, and nothing is asked for.
  const odd = await open(pages.history, `${HISTORY}#ledger?source=%3Cb%3E&workflow=abc&page=0&sort=jobs&dir=up`);
  assert.deepEqual(await run(odd.cdp, () => [document.getElementById("f-source").value, document.getElementById("f-workflow").value]), ["all", "all"]);
  assert.equal(await exactOf(odd.cdp, "#saved"), realized(ALL));
  await clean(odd.cdp, odd.problems, odd.logged, odd.requests);
  // A workflow with no kept run is still named by the control that holds it.
  const none = await openLive("history", { url: `${HISTORY}#ledger?workflow=999` });
  await answered(none.cdp);
  assert.deepEqual(await run(none.cdp, () => [document.getElementById("f-workflow").value, document.getElementById("f-workflow").selectedOptions[0].textContent]), ["999", "Workflow 999 (no kept runs)"]);
  assert.match(await scopeOf(none.cdp), /^No run attempt matches the filters\. 124 run attempts are kept\. Filters: workflow 999\. /);
});

test("a question that fails leaves everything as it was, says why, and is asked again only when the reader says so", async () => {
  const broken = report(ALL, { page: 2 });
  const refuse = (status) => ({ status, headers: { "content-type": "text/plain" }, body: "no" });
  const ok = (body) => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  for (const [what, reply, why] of [
    ["a lost connection", null, "the connection failed. Check it, then try again."],
    ["a limit", refuse(429), "the server answered 429, too many requests for now. Wait a little, then try again."],
    ["a server error", refuse(503), "the server answered 503."],
    ["a history that changed under the question", refuse(409), "the report changed while it was being read."],
    ["a refusal", refuse(400), "the service refused what was asked for."],
    ["a report no longer there", refuse(404), "the server answered 404. The report may have been withdrawn, or your access to it may have ended."],
    ["an answer that is not data", { status: 200, headers: { "content-type": "text/html" }, body: "<p>hello</p>" }, "the answer did not match the expected format."],
    ["a record outside the shape", ok({ ...broken, rows: [{ ...broken.rows[0], job_names: ["build"] }, ...broken.rows.slice(1)] }), "the answer did not match the expected format."],
    ["an answer to another question", ok(report(ALL, { page: 2, source: "branch" })), "the answer did not match the expected format."],
    ["another repository's answer", ok({ ...broken, repo: "example/gadgets" }), "the answer did not match the expected format."],
    ["the older shape, from an older service", ok({ schema: "stoop.hosted.history/1", repo: REPO, mode: "public", rows: broken.rows, next: null }), "the answer did not match the expected format."],
    ["totals that do not add up", ok({ ...broken, summary: { ...broken.summary, all: { ...broken.summary.all, realized: broken.summary.all.realized + 1 } } }), "the answer did not match the expected format."],
    ["an invalid interrupted filter", ok({ ...broken, query: { ...broken.query, interrupted: "yes" } }), "the answer did not match the expected format."],
    ["an interruption count beyond the runs", ok({ ...broken, summary: { ...broken.summary, all: { ...broken.summary.all, interrupted: broken.summary.all.runs + 1 } } }), "the answer did not match the expected format."],
    ["interruption uncertainty beyond all uncertainty", ok({ ...broken, summary: { ...broken.summary, all: { ...broken.summary.all, interrupted_unknown: broken.summary.all.unknown + 1 } } }), "the answer did not match the expected format."],
    ["an interruption count without its uncertainty", ok({ ...broken, summary: { ...broken.summary, all: Object.fromEntries(Object.entries(broken.summary.all).filter(([k]) => k !== "interrupted_unknown")) } }), "the answer did not match the expected format."],
  ]) {
    const { cdp, live, problems, logged, requests } = await openLive("history", { reply: (n) => (n <= 2 ? reply : undefined) });
    const before = await run(cdp, () => ["top", "overview", "where", "trend", "ledger", "pricing", "worth"].map((id) => document.getElementById(id).textContent));
    const hand = await go(cdp, "next");
    await quiet(200);
    assert.deepEqual(live.asked(), ["page=2"], `${what}: asked once, and never again by itself`);
    assert.deepEqual(await noticeOf(cdp), { words: `Page 2 of the runs could not be loaded: ${why} What is shown is as it was.`, act: "Try again", href: null }, what);
    assert.deepEqual(await run(cdp, () => ["top", "overview", "where", "trend", "ledger", "pricing", "worth"].map((id) => document.getElementById(id).textContent)), before, `${what}: nothing drawn changed`);
    assert.deepEqual(await run(cdp, () => [document.activeElement.dataset.go, document.getElementById("main").dataset.asking ?? null]), ["next", null], what);
    // The notice moved nothing under the pointer either: pressed again there, it is the same step, not a run in the chart.
    assert.equal(await stepAt(cdp, hand), "next", `${what}: the step is where it was`);
    // Asked again, it fails again: the button stays under the reader's hand.
    await run(cdp, () => document.querySelector("#notice button").focus());
    await key(cdp, "Enter");
    await answered(cdp);
    assert.deepEqual(live.asked(), ["page=2", "page=2"], what);
    assert.equal(await run(cdp, () => document.activeElement.textContent), "Try again", `${what}: focus is still on the button`);
    // The third time it is answered, and the notice goes.
    await key(cdp, "Enter");
    await answered(cdp);
    assert.deepEqual(live.asked(), ["page=2", "page=2", "page=2"], what);
    assert.equal(await noticeOf(cdp), null, what);
    assert.deepEqual(await keysShown(cdp), paged(SORTED, 2).map(keyOf), what);
    assert.equal(await run(cdp, () => document.activeElement.closest("#strip, #ledger") !== null), true, `${what}: focus did not fall off the page`);
    // The browser logs a lost connection as refused, a word the policy check takes for its own, so it is left out here.
    await clean(cdp, problems, logged.filter((l) => !/ERR_CONNECTION_REFUSED/.test(l)), requests, live.allowed);
  }
});

test("a session that ended offers the way back in, and the page never sends itself there", async () => {
  const { cdp, live, problems, requests } = await openLive("history", { reply: () => plain(401, "Unauthorized") });
  await setField(cdp, "#f-source", "merge_queue");
  assert.deepEqual(await noticeOf(cdp), {
    words: "The report with those filters could not be loaded: your session ended. What is shown is as it was.", act: "Sign in again", href: `/auth/login?return=${encodeURIComponent(PATH)}`,
  });
  // The controls go back to what is drawn, since that is what the figures are of.
  assert.equal(await run(cdp, () => document.getElementById("f-source").value), "all");
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  assert.equal(await run(cdp, () => location.pathname), PATH);
  assert.deepEqual(requests.filter((r) => r.url.includes("/auth/login")), []);
  assert.equal(live.wire.length, 1);
  assert.deepEqual(problems, []);
  await run(cdp, () => window.scrollTo(0, document.getElementById("overview").offsetTop));
  await shot(cdp, "history-signed-out");
});

test("a failed search keeps its words, and a failed choice can be chosen again or left", async () => {
  const { cdp, live, problems } = await openLive("history", { reply: (n) => (n === 1 || n === 3 ? plain(503, "unavailable") : undefined) });
  await setField(cdp, "#f-query", "feature");
  assert.equal(await run(cdp, () => document.getElementById("f-query").value), "feature", "the words are still there to search for");
  assert.match((await noticeOf(cdp)).words, /^The report with those filters could not be loaded: the server answered 503\./);
  const depth = await run(cdp, () => history.length);
  await key(cdp, "Enter");
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1 search:feature", "page=1 search:feature"]);
  assert.equal(await noticeOf(cdp), null);
  assert.deepEqual(await keysShown(cdp), paged(searched(SORTED, "feature")).map(keyOf));
  assert.equal(await run(cdp, () => history.length), depth, "trying the same choice again adds no step for Back");
  // Left alone, a failed page is forgotten as soon as the reader goes elsewhere in the report.
  await go(cdp, "next");
  assert.match((await noticeOf(cdp)).words, /^Page 2 of the runs could not be loaded/);
  await press(cdp, "#section-links a[data-section='where']");
  await answered(cdp);
  assert.equal(await noticeOf(cdp), null);
  assert.equal(live.wire.length, 3, "and leaving it asks for nothing");
  // The same step can be taken again.
  await go(cdp, "next");
  assert.deepEqual(live.asked().slice(3), ["page=2 search:feature"]);
  assert.deepEqual(await keysShown(cdp), paged(searched(SORTED, "feature"), 2).map(keyOf));
  assert.deepEqual(problems, []);
});

test("a newer choice takes the place of one still on its way, whichever answer comes back first", async () => {
  // deaf: the page gives the first question up and its answer comes all the same, as when it was already on the wire.
  for (const deaf of [false, true]) {
    const { cdp, live, problems } = await openLive("history", { hold: true, deaf });
    const choose = (value) => run(cdp, (v) => {
      const el = document.getElementById("f-source");
      el.value = v;
      el.dispatchEvent(new Event("change", { bubbles: true }));
    }, value);
    await choose("merge_queue");
    await choose("branch");
    assert.equal((await flightOf(cdp)).asked.length, 2);
    // The second answer arrives, and is drawn.
    await run(cdp, () => window.__release(1));
    await answered(cdp);
    const rows = SORTED.filter((r) => r.run.ref_kind === "branch");
    assert.deepEqual(await keysShown(cdp), paged(rows).map(keyOf));
    // Then the first, for a choice the reader has left. It changes nothing.
    await run(cdp, () => window.__release(0));
    await quiet();
    assert.deepEqual(await keysShown(cdp), paged(rows).map(keyOf), "the late answer is dropped");
    assert.equal(await run(cdp, () => document.getElementById("f-source").value), "branch");
    assert.equal(await exactOf(cdp, "#saved"), realized(rows));
    assert.equal(await noticeOf(cdp), null, "and giving a question up is not a failure");
    assert.equal(live.wire.length, deaf ? 2 : 1);
    // Choosing what is drawn while another choice is on its way gives that one up and asks for nothing.
    const again = await openLive("history", { hold: true });
    await run(again.cdp, () => { const el = document.getElementById("f-gaps"); el.checked = true; el.dispatchEvent(new Event("change", { bubbles: true })); });
    await run(again.cdp, () => { const el = document.getElementById("f-gaps"); el.checked = false; el.dispatchEvent(new Event("change", { bubbles: true })); });
    await answered(again.cdp);
    await run(again.cdp, () => window.__release());
    await quiet(200);
    assert.deepEqual(await keysShown(again.cdp), paged(SORTED).map(keyOf));
    assert.equal(again.live.wire.length, 0);
    assert.deepEqual([...problems, ...again.problems], []);
  }
});

test("an address with its own filters or an older bookmark opens on what the service sent, and asks for nothing", async () => {
  // Filtered, and on its second page, from the address's own query.
  const pulls = SORTED.filter((r) => r.run.ref_kind === "pull_request");
  const { cdp, live, problems, logged, requests } = await openLive("queried", { rows: ALL });
  await clean(cdp, problems, logged, requests);
  assert.deepEqual(await run(cdp, () => [document.getElementById("f-source").value, document.querySelector("#pager [aria-current='page']").textContent]), ["pull_request", "Page 2"]);
  assert.deepEqual(await keysShown(cdp), paged(pulls, 2).map(keyOf));
  assert.equal(await exactOf(cdp, "#saved"), realized(pulls));
  // The first choice after it moves the whole choice into the fragment, so the address never says two things.
  await press(cdp, "#f-clear");
  await answered(cdp);
  assert.deepEqual(await run(cdp, () => [location.search, location.hash]), ["", ""]);
  assert.deepEqual(live.asked(), ["page=1"]);
  assert.equal(await exactOf(cdp, "#saved"), realized(ALL));
  // A bookmark from before the pages were numbered names a place in the history: its list starts there, and runs to
  // the end of the page that place is on. Every total is still of everything kept.
  const old = await openLive("placed", { rows: ALL });
  await clean(old.cdp, old.problems, old.logged, old.requests);
  assert.deepEqual(await keysShown(old.cdp), SORTED.slice(30, 40).map(keyOf));
  assert.match(await textOf(old.cdp, "ledger-note"), /^Runs 31 to 40 of 124, newest first\. .+ The link that opened this report starts the list part way down page 2\. Show the whole page$/);
  assert.equal(await exactOf(old.cdp, "#saved"), realized(ALL));
  // The steps lead to the pages on either side, and the page's own number to the whole of it.
  const pager = await pagerOf(old.cdp);
  assert.deepEqual([pager[0], pager[2], pager.at(-1)], [["Previous", "#ledger?page=1"], ["Page 2", "#ledger?page=2"], ["Next", "#ledger?page=3"]]);
  // Moving to another section asks for nothing. Taking a step does, and the bookmark leaves the address.
  await press(old.cdp, "#section-links a[href='#where']");
  await quiet(200);
  assert.equal(old.live.wire.length, 0);
  await go(old.cdp, "page-2");
  assert.deepEqual(old.live.asked(), ["page=2"]);
  assert.deepEqual(await keysShown(old.cdp), paged(SORTED, 2).map(keyOf));
  assert.deepEqual(await run(old.cdp, () => [location.search, location.hash]), ["", "#ledger?page=2"]);
  assert.deepEqual(old.problems, []);
  // A bookmark older than anything kept: the list is empty and says why, and the figures are not.
  const end = await openLive("pastEnd", { rows: SORTED.slice(0, 40) });
  await clean(end.cdp, end.problems, end.logged, end.requests);
  assert.equal(await run(end.cdp, () => document.getElementById("ledger-list").hidden), true);
  assert.equal(await run(end.cdp, () => document.querySelector("#empty p").textContent), "This is the end of the kept history: the link that opened this page points past the oldest run attempt.");
  assert.equal(await textOf(end.cdp, "ledger-note"), "None of the 40 run attempts in view is listed here.");
  assert.equal(await exactOf(end.cdp, "#saved"), realized(SORTED.slice(0, 40)));
  await press(end.cdp, "#empty a");
  await answered(end.cdp);
  assert.deepEqual(end.live.asked(), ["page=1"]);
  assert.deepEqual(await keysShown(end.cdp), paged(SORTED).map(keyOf));
  // Part way down the only page, on a phone: there is no page to step to, so the line that says which runs are listed
  // holds the way to the rest of them, and takes focus once they are all there.
  const only = await openLive("placedOnly", { rows: SORTED.slice(0, 15), view: MOBILE });
  await clean(only.cdp, only.problems, only.logged, only.requests);
  assert.deepEqual(await keysShown(only.cdp), SORTED.slice(5, 15).map(keyOf));
  assert.match(await textOf(only.cdp, "ledger-note"), /^Runs 6 to 15 of 15, newest first\. .+ part way down page 1\. Show the whole page$/);
  assert.equal(await pagerOf(only.cdp), null);
  await shotOf(only.cdp, "bookmark-only-mobile", "#ledger");
  await press(only.cdp, "#ledger-note a");
  await answered(only.cdp);
  assert.deepEqual(only.live.asked(), ["page=1"]);
  assert.deepEqual(await keysShown(only.cdp), SORTED.slice(0, 15).map(keyOf));
  assert.match(await textOf(only.cdp, "ledger-note"), /^Runs 1 to 15 of 15, newest first\. Open a row for its jobs, commands and cost\.$/);
  assert.deepEqual(await run(only.cdp, () => [document.activeElement.id, location.search, location.hash]), ["ledger-note", "", "#ledger?page=1"]);
  assert.deepEqual(only.problems, []);
});

test("signing out while an answer is on its way leaves nothing to draw on, and no error", async () => {
  const live = service(PRIVATE, { mode: "private" });
  const answer = (request) => (request.url === `${ORIGIN}/auth/logout` ? { status: 303, headers: { location: "/" }, body: "" } : live.answer(request));
  const { cdp, problems } = await open(pages.private, `${HISTORY}#overview`, DESKTOP, { answer, hold: true, deaf: true });
  await run(cdp, () => {
    const el = document.getElementById("f-source");
    el.value = "branch";
    el.dispatchEvent(new Event("change", { bubbles: true }));
  });
  assert.equal((await flightOf(cdp)).now, 1, "a question is on its way");
  await press(cdp, "#signout");
  await until(cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  await run(cdp, () => window.__release());
  await quiet();
  assert.deepEqual(problems, [], "the late answer did not throw");
  assert.match(await textOf(cdp, "main"), /^You are signed out/);
  assert.equal(await run(cdp, () => document.getElementById("stoop-data")), null);
  assert.deepEqual(await run(cdp, () => [location.pathname, location.search, location.hash]), [PATH, "", ""], "the address keeps no choice either");
  assert.equal((await flightOf(cdp)).asked.length, 1, "nothing more was asked for once signed out");
});

// Where keyboard focus is, and whether it is the very control that had it before: the page redraws a block by
// drawing new nodes, so the same control is a new node with the same kind, class and place.
const focusNow = (cdp) => run(cdp, () => {
  const at = document.activeElement;
  return {
    tag: at.localName, text: at.textContent.trim().slice(0, 60), cls: at.getAttribute("class"), home: at.closest("[id]")?.id ?? null,
    sameNode: at === window.__was, oldNodeStillDrawn: window.__was?.isConnected ?? null,
  };
});
// A filter answered while the reader is somewhere else in the report.
const ask = (cdp, selector, value) => run(cdp, (s, v) => {
  const el = document.querySelector(s);
  if (el.type === "checkbox") el.checked = v;
  else el.value = v;
  el.dispatchEvent(new Event("change", { bubbles: true }));
}, selector, value);

test("an answer arriving keeps keyboard focus on the control a reader is on, in a row, in its details or elsewhere in the report", async () => {
  // A run on the first page before and after: the filter keeps every pull request run, this one among them.
  const row = paged(SORTED).find((r) => r.run.ref_kind === "pull_request" && r.run.pr_number !== null && gappy(r)) ?? paged(SORTED).find((r) => r.run.ref_kind === "pull_request" && r.run.pr_number !== null);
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
    ["a line in the breakdown", "#by-source a.drill[data-narrows='source=pull_request']", false],
    ["the JSON link under the overview", "#coverage a[download]", false],
  ];
  for (const [name, selector, details] of controls) {
    const { cdp, problems } = await openLive("history", { hold: true });
    if (details) await press(cdp, `${tr} .toggle`);
    await ask(cdp, "#f-source", "pull_request");
    // The answer is held, so the reader has time to get to the control. Take focus there, and keep a hold of the
    // node, to tell afterwards that what has focus is a new one.
    const was = await run(cdp, (s) => {
      const el = document.querySelector(s);
      if (!el) throw new Error(`nothing matches ${s}`);
      el.focus();
      window.__was = el;
      return { tag: el.localName, cls: el.getAttribute("class"), home: el.closest("[id]").id };
    }, selector);
    assert.equal((await focusNow(cdp)).sameNode, true, `${name}: it took focus`);
    await run(cdp, () => window.__release());
    await answered(cdp);
    const now = await focusNow(cdp);
    assert.deepEqual([now.sameNode, now.oldNodeStillDrawn], [false, false], `${name}: the answer drew a new control, and the one that had focus is gone`);
    assert.deepEqual([now.tag, now.cls, now.home], [was.tag, was.cls, was.home], `${name}: focus is on the same control`);
    assert.deepEqual(problems, [], name);
  }
});

test("focus follows the control, not its place, when an answer changes the order of a block", async () => {
  const { cdp, problems } = await openLive("flip", { hold: true });
  const order = () => run(cdp, () => [...document.querySelectorAll("#by-workflow a.drill")].map((a) => a.textContent));
  assert.deepEqual(await order(), ["CI", "Release"]);
  await ask(cdp, "#f-gaps", true);
  await run(cdp, () => {
    const a = document.querySelector("#by-workflow a.drill");
    a.focus();
    window.__was = a;
  });
  await run(cdp, () => window.__release());
  await answered(cdp);
  assert.deepEqual(await order(), ["Release", "CI"], "the lines changed places");
  const now = await focusNow(cdp);
  assert.deepEqual([now.sameNode, now.tag, now.text, now.home], [false, "a", "CI", "by-workflow"], "focus stayed with the line it was on, now second in its block");
  // The line holds the new filter in its address, so it still opens what it says.
  assert.equal(await run(cdp, () => document.activeElement.getAttribute("href")), "#ledger?workflow=101&gaps=1");
  assert.deepEqual(problems, []);
});

test("a control that is no longer drawn hands focus to the line that names the runs, never to another control", async () => {
  // A reader on a link in a row turns the page from elsewhere: the row goes, and its link with it.
  const { cdp, problems } = await openLive("history", { hold: true });
  const gone = paged(SORTED)[19];
  await run(cdp, () => document.querySelector('#pager a[data-go="next"]').click());
  await until(cdp, () => document.getElementById("main").dataset.asking === "runs");
  await run(cdp, (k) => document.querySelector(`#run-${k.replace("/", "-")} .c-run > a`).focus(), keyOf(gone));
  await run(cdp, () => window.__release());
  await answered(cdp);
  assert.ok(!(await keysShown(cdp)).includes(keyOf(gone)), "the row is gone");
  assert.equal(await run(cdp, () => document.activeElement.id), "ledger-note");
  assert.deepEqual(problems, []);
  // One who has gone on to another part of the report is left there: the answer does not call them back.
  const away = await openLive("history", { hold: true });
  await run(away.cdp, () => document.querySelector('#pager a[data-go="next"]').click());
  await until(away.cdp, () => document.getElementById("main").dataset.asking === "runs");
  await run(away.cdp, () => { window.__was = document.querySelector("#by-source a.drill"); window.__was.focus(); });
  await run(away.cdp, () => window.__release());
  await answered(away.cdp);
  assert.deepEqual(await keysShown(away.cdp), paged(SORTED, 2).map(keyOf));
  assert.equal((await focusNow(away.cdp)).sameNode, true);
  assert.deepEqual(away.problems, []);
});

test("a run opens with its links, jobs, evidence and command timing", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history", { url: `${HISTORY}#ledger?q=${ALL[100].run.id}` });
  await answered(cdp);
  const r = ALL[100];
  const id = keyOf(r);
  await press(cdp, `#rows tr.run[data-key="${id}"] .toggle`);
  const detail = await run(cdp, (k) => {
    const row = document.querySelector(`#rows tr.run[data-key="${k}"]`);
    const panel = row.nextElementSibling;
    return {
      expanded: row.querySelector(".toggle").getAttribute("aria-expanded"),
      detail: panel.classList.contains("detail"),
      links: [...panel.querySelectorAll(".links a")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("download")]),
      commands: panel.querySelectorAll(".cmd-table tbody tr").length,
      first: [...panel.querySelectorAll(".cmd-table tbody tr:first-child td")].map((td) => td.textContent),
      heads: [...panel.querySelectorAll(".cmd-table thead th")].map((th) => th.textContent),
      timing: panel.querySelector(".cmd-table").textContent,
      own: [...panel.querySelectorAll(".cmp-facts .pval")].map((v) => Number(v.dataset.ms)),
      focused: document.activeElement?.closest("tr")?.dataset.key,
    };
  }, id);
  assert.equal(detail.expanded, "true");
  assert.ok(detail.detail);
  assert.equal(detail.focused, id, "focus stays on the row's control");
  assert.deepEqual(detail.links.map(([, href]) => href), [
    `/${REPO}/runs/${r.run.id}/attempts/1`,
    `https://github.com/${REPO}/actions/runs/${r.run.id}/attempts/1`,
    `https://github.com/${REPO}/commit/${r.run.head_sha}`,
    ...(r.run.pr_number !== null ? [`https://github.com/${REPO}/pull/${r.run.pr_number}`] : []),
    `/${REPO}/runs/${r.run.id}/attempts/1/data.json`,
  ]);
  assert.equal(detail.links[0][0], "Open this attempt's page");
  // The run number in the row is the way to the attempt's own page.
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-run > a`).getAttribute("href"), id), `/${REPO}/runs/${r.run.id}/attempts/1`);
  assert.equal(detail.links.at(-1)[2], `example-widgets-run-${r.run.id}-attempt-1.json`);
  const facts = await factsOf(cdp);
  assert.deepEqual(facts[`Job records (${r.totals.jobs})`][0], ["Complete record", String(r.totals.tracked)]);
  assert.deepEqual(facts[`Commands (${r.totals.commands})`].slice(0, 3), [["Stooped", String(r.totals.skipped)], ["Ran", String(r.totals.ran)], ["Exited early", String(r.totals.exited_early)]]);
  assert.deepEqual(facts.Evidence[0], ["Commands without both timings", String(r.savings.unknown)]);
  // The heaviest command comes first, with its own pair; a command without both timings says so.
  assert.equal(detail.commands, 12);
  const weight = (c) => Math.max(c.without_ms ?? 0, c.ms ?? 0, c.prior_ms ?? 0);
  assert.equal(detail.first[0], r.commands.slice().sort((a, b) => weight(b) - weight(a) || a.cmd.localeCompare(b.cmd))[0].cmd.slice(0, 12));
  assert.deepEqual(detail.heads, ["Command digest", "Outcome", "Full", "Ran", "Saved"]);
  assert.deepEqual(["Stooped", "Ran", "Exited early", "Unknown"].filter((w) => !detail.timing.includes(w)), []);
  assert.ok(r.commands.some((c) => !Object.hasOwn(c, "without_ms")) && detail.timing.includes("not paired"));
  // The run's own comparison sits above its facts, on its own scale: Full, Ran and Saved.
  assert.deepEqual(detail.own, [r.comparison.without_ms, r.comparison.with_ms, r.savings.realized_ms]);
  await shot(cdp, "history-run-open");
  // Without command detail, or with an empty list, the panel says which.
  for (const [other, words] of [[ALL[95], /published command detail, and it listed no commands/], [ALL[96], /Command detail was not published/]]) {
    await setField(cdp, "#f-query", String(other.run.id));
    await press(cdp, `#rows tr.run[data-key="${keyOf(other)}"] .toggle`);
    assert.match(await run(cdp, () => document.querySelector("tr.detail").textContent), words);
  }
  // Selecting a column in the chart of the page opens that run in the list, and turning the page closes it.
  await setField(cdp, "#f-query", "");
  const target = keyOf(paged(SORTED)[12]);
  await press(cdp, `#plot-runs .slot[data-key="${target}"]`);
  assert.equal(await run(cdp, () => document.querySelector("tr.run.open")?.dataset.key), target);
  assert.equal(await run(cdp, (k) => document.querySelector(`#plot-runs .slot[data-key="${k}"]`).classList.contains("sel"), target), true);
  await go(cdp, "next");
  assert.equal(await run(cdp, () => document.querySelectorAll("tr.run.open, tr.detail, #plot-runs .sel").length), 0);
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("zero, unknown and unavailable stay distinct in the list", async () => {
  // Runs of each kind, listed together: a measured zero, one with untimed commands, an older record, and ones whose
  // names GitHub did not give.
  const older = SORTED.find((r) => r.v === 1 && r.savings.realized_ms > 0);
  const named = SORTED.find((r) => r.run.workflow_id === 101 && r.workflow === "CI");
  const { cdp } = await open(mirror(report([...new Set([ALL[110], ALL[105], ALL[90], ALL[115], ALL[85], older, named])])));
  const cell = (r, c) => run(cdp, (k, col) => document.querySelector(`#rows tr.run[data-key="${k}"] .${col}`).textContent, keyOf(r), c);
  const saved = (r) => run(cdp, (k) => {
    const c = document.querySelector(`#rows tr.run[data-key="${k}"] .c-saved`);
    return [c.querySelector(".num, .na").textContent, c.querySelector(".gapnote")?.textContent ?? null];
  }, keyOf(r));
  // Commands without both timings are left out of Saved on their own: never added to it, never taken for stooped.
  assert.deepEqual(await saved(ALL[110]), ["0 s", "2 untimed, left out"]);
  assert.deepEqual(await saved(ALL[105]), ["0 s", null]);
  assert.equal(await cell(ALL[105], "c-saved"), "Saved 0 s");
  // Untimed savings are not measured, not free; a record with no pairs is not paired, not zero.
  assert.equal(await cell(ALL[110], "c-cost"), "Est. cost Not measured");
  assert.match(await cell(ALL[110], "c-cmp"), /^Full .+, Ran .+$/);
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
  const method = await textOf(cdp, "method");
  assert.match(method, /left out of every total rather than counted as zero, and only that time: the rest of its job and run still counts/);
  assert.match(method, /successful command can lack a timing/);
  assert.match(method, /missing price affects only the cost estimate/);
  // No sentence or title presumes an untimed command was one Stoop left out.
  const said = await run(cdp, () => `${document.getElementById("main").textContent} ${[...document.querySelectorAll("[title]")].map((n) => n.title).join(" ")}`);
  assert.doesNotMatch(said, /skips? or omissions?|untimed skips?|skips? untimed|untimed stooped|stooped untimed/i);
});

// The jobs in the headline as drawn: the total, each outcome's count and share of the bar, and what they cover.
const jobsOf = (cdp) => run(cdp, () => {
  const bar = document.querySelector("#jobs-bar .stack");
  const whole = bar?.getBoundingClientRect().width ?? 0;
  return {
    total: document.getElementById("jobs-n").textContent, cover: document.getElementById("jobs-cover").textContent,
    counts: Object.fromEntries([...document.querySelectorAll("#jobs-key > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector("dd").textContent])),
    bar: bar ? Object.fromEntries([...bar.children].map((s) => [s.className, s.getBoundingClientRect().width / whole])) : null,
  };
});
// A column of a chart as drawn: the height of each part, by outcome, and whether it carries the mark for no record.
const columnsOf = (cdp, selector) => run(cdp, (s) => [...document.querySelectorAll(s)].map((g) => ({
  key: g.dataset.day ?? g.dataset.key,
  parts: Object.fromEntries([...g.querySelectorAll("rect[class^='k-']")].map((r) => [r.getAttribute("class").split(" ")[0], Number(r.getAttribute("height"))])),
  hollow: g.querySelector(".m-none") !== null,
})), selector);

test("jobs are counted by outcome beside the time, never from it, and the ones not recorded are never zero", async () => {
  const { cdp, problems, logged, requests } = await open(pages.outcomes);
  await clean(cdp, problems, logged, requests);
  // Three of the five runs carry outcomes. Their jobs are added one by one; the other two are left out and counted so.
  const told = OUTCOME_ROWS.filter((r) => r.breakdown);
  assert.equal(told.length, 3);
  const jobs = await jobsOf(cdp);
  assert.deepEqual([jobs.total, jobs.counts, jobs.cover], ["40 jobs", { "Ran in full": "8", Mixed: "1", Stooped: "13", "Not launched": "10", Other: "8" },
    "Recorded in 3 of 5 run attempts; the others carry no job outcomes and are not counted here."]);
  assert.deepEqual(Object.keys(jobs.bar), ["k-full", "k-mixed", "k-stooped", "k-not_launched", "k-other"], "work that ran first, then what Stoop left out, then the rest");
  for (const [kind, n] of [["k-full", 8], ["k-stooped", 13], ["k-not_launched", 10], ["k-other", 8]]) assert.ok(Math.abs(jobs.bar[kind] - n / 40) < 0.01, `${kind} is ${jobs.bar[kind]} of the bar`);
  // By day. The first and the second day have twenty jobs each, and the second took a tenth of the time: the columns
  // are equally tall, since they are jobs and not time.
  const [d1, d2, d3] = [20, 22, 25].map((d) => FIRST + d);
  const days = await columnsOf(cdp, "#plot-jobs .day");
  assert.deepEqual(days.map((d) => [Number(d.key), Object.keys(d.parts), d.hollow]), [
    [d1, ["k-full", "k-mixed", "k-stooped", "k-not_launched", "k-other"], false], [d2, ["k-full", "k-stooped", "k-not_launched"], true], [d3, [], true],
  ], "a day only some runs recorded has its column and the mark, and one that none did has the mark alone");
  const tall = (d) => Object.values(d.parts).reduce((a, b) => a + b, 0);
  assert.ok(Math.abs(tall(days[0]) - tall(days[1])) < 6, `${tall(days[0])} and ${tall(days[1])}`);
  assert.ok(Math.abs(days[1].parts["k-stooped"] / days[1].parts["k-not_launched"] - 10 / 8) < 0.05, "ten jobs against eight");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#table-jobs tbody tr")].map((tr) => [...tr.children].map((td) => td.textContent))), [
    ["11 Dec 2026", "2", "6", "1", "3", "2", "8"], ["13 Dec 2026", "1 of 2 recorded", "2", "0", "10", "8", "0"], ["16 Dec 2026", "1", "Not recorded"],
  ]);
  assert.equal(await textOf(cdp, "readout-jobs"),
    "From 11 Dec to 16 Dec 2026: 40 jobs, 8 ran in full, 1 mixed, 13 stooped, 10 not launched and 8 other. A hollow mark under a day means some of its run attempts carry no job outcomes.");
  const point = async (day) => {
    const at = await run(cdp, (d) => {
      const hit = document.querySelector(`#plot-jobs .day[data-day="${d}"] .hit`);
      hit.scrollIntoView({ block: "center" });
      const r = hit.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }, day);
    await cdp.send("Input.dispatchMouseEvent", { type: "mouseMoved", ...at });
    await settle(cdp);
    return textOf(cdp, "readout-jobs");
  };
  assert.equal(await point(d1), "11 Dec 2026: 20 jobs in 2 run attempts, 6 ran in full, 1 mixed, 3 stooped, 2 not launched and 8 other.");
  assert.equal(await point(d2), "13 Dec 2026: 20 jobs in the 1 of 2 run attempts that recorded them, 2 ran in full, 10 stooped and 8 not launched.");
  assert.equal(await point(d3), "16 Dec 2026: 1 run attempt, with no job outcomes recorded.");
  // Each run on the page, its jobs drawn above its Saved on a scale of their own.
  const columns = await columnsOf(cdp, "#plot-runs .slot");
  assert.deepEqual(columns.map((c) => c.key), OUTCOME_ROWS.slice().sort(newest).map(keyOf), "in the order of the list");
  assert.deepEqual(columns.map((c) => c.hollow), [true, true, false, false, false]);
  assert.match(await textOf(cdp, "readout-runs"), /^The 5 runs on this page, left to right as listed: jobs above, Saved below\. A hollow mark above is a run with no job outcomes\. Select a column to open its row\.$/);
  await shotOf(cdp, "outcomes-top", "#top");
  await shotOf(cdp, "outcomes-trend", "#trend");
  // Opened, a run says what became of its jobs, or that it was not recorded: words, never five zeros.
  const [with_, without] = [OUTCOME_ROWS[0], OUTCOME_ROWS[4]];
  await press(cdp, `#rows tr.run[data-key="${keyOf(with_)}"] .toggle`);
  assert.deepEqual((await factsOf(cdp))["Jobs by outcome (12)"], [["Ran in full", "5"], ["Mixed", "1"], ["Stooped", "3"], ["Not launched", "2"], ["Other", "1"]]);
  await press(cdp, `#rows tr.run[data-key="${keyOf(without)}"] .toggle`);
  assert.deepEqual((await factsOf(cdp))["Jobs by outcome"], []);
  assert.match(await run(cdp, () => document.querySelector("tr.detail .facts").textContent), /Jobs by outcomeNot recorded: this attempt was published without job outcomes\./);
  // The headline of the whole invented history counts the same way, over every run kept and not the page of them.
  const history = await open(pages.history);
  const sums = ALL.filter((r) => r.breakdown).reduce((a, r) => Object.fromEntries(Object.keys(a).map((k) => [k, a[k] + r.breakdown.jobs[k]])), { full: 0, mixed: 0, stooped: 0, not_launched: 0, other: 0 });
  const drawn = await jobsOf(history.cdp);
  assert.deepEqual(Object.values(drawn.counts), Object.values(sums).map(fmtN));
  assert.equal(drawn.cover, `Recorded in ${ALL.filter((r) => r.breakdown).length} of 124 run attempts; the others carry no job outcomes and are not counted here.`);
  assert.deepEqual(problems, []);
});

test("a report with no job outcomes says so in every place that would draw them", async () => {
  const { cdp, problems, logged, requests } = await open(pages.windowAll);
  await clean(cdp, problems, logged, requests);
  const words = "Not recorded: no run attempt in view carries job outcomes.";
  assert.deepEqual(await jobsOf(cdp), { total: "", cover: words, counts: {}, bar: null });
  assert.equal(await run(cdp, () => document.querySelector("#plot-jobs .empty-plot").textContent), words);
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-jobs svg").length), 0, "no chart of zeros");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#table-jobs tbody tr td:last-child")].map((td) => td.textContent)), Array(4).fill("Not recorded"));
  // Words in a chart cannot wrap, so where the runs' jobs would be there are only two. The line under the chart says it
  // in full, and so does the chart's own label, for a reader who cannot see it.
  const why = "Job outcomes were not recorded for these runs.";
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#plot-runs .tick")].map((n) => n.textContent).filter((t) => /record/i.test(t))), ["Not recorded"]);
  assert.ok((await textOf(cdp, "readout-runs")).includes(` ${why} `), "the line under the chart");
  assert.ok((await run(cdp, () => document.querySelector("#plot-runs svg").getAttribute("aria-label"))).includes(` ${why} `), "the chart's label");
  // On the narrowest screen, in the page's faces and in wider ones, all of it stays inside the screen and its own box.
  for (const wide of [false, true]) {
    const small = await open(pages.windowAll, HISTORY, SMALL);
    if (wide) await wideFaces(small.cdp);
    const o = await overflow(small.cdp);
    assert.deepEqual(o.out, [], `elements leave the screen${wide ? ", in wide faces" : ""}`);
    assert.deepEqual(await spill(small.cdp, "#jobs-cover, #plot-jobs .empty-plot, #readout-runs"), [], "a note leaves its box");
    const label = await run(small.cdp, () => {
      const box = document.getElementById("plot-runs").getBoundingClientRect();
      const words = [...document.querySelectorAll("#plot-runs .tick")].find((n) => n.textContent === "Not recorded").getBoundingClientRect();
      return { left: words.left - box.left, right: box.right - words.right };
    });
    assert.ok(label.left >= 0 && label.right >= 0, `the words leave the chart: ${JSON.stringify(label)}`);
    assert.deepEqual(await tangled(small.cdp), [], "words in a chart run into each other");
    await shotOf(small.cdp, `outcomes-none-small${wide ? "-wide-faces" : ""}`, "#ledger");
    await shotOf(small.cdp, `outcomes-none-small-days${wide ? "-wide-faces" : ""}`, "#chart-jobs");
  }
  // In another order the ends of the runs' chart are named in words, which are longer than dates. A list this short has
  // no room there for both, so only the first is named; a full page has, and names both.
  const ends = (page) => run(page, () => [...document.querySelectorAll("#plot-runs .tick")].map((n) => n.textContent).filter((t) => /listed/.test(t)));
  for (const [name, rows, want] of [["windowAll", ROWS.windowAll, ["first listed"]], ["history", ROWS.history, ["first listed", "last listed"]]]) {
    const byCost = await openLive(name, { url: `${HISTORY}#ledger?sort=cost`, rows, view: SMALL });
    await answered(byCost.cdp);
    assert.deepEqual(byCost.live.asked(), ["page=1&sort=cost"], name);
    assert.deepEqual(await ends(byCost.cdp), want, name);
    assert.deepEqual(await tangled(byCost.cdp), [], `${name}: words in a chart run into each other`);
    await clean(byCost.cdp, byCost.problems, byCost.logged, byCost.requests, byCost.live.allowed);
  }
  const one = await open(pages.olderRun, ADDRESS.olderRun);
  await clean(one.cdp, one.problems, one.logged, one.requests);
  assert.equal(await textOf(one.cdp, "jobs-cover"), "Not recorded: this attempt carries no job outcomes.");
});

// The cost's own sum as drawn: its columns, then each line's name and note, its time, and what it came to with how that
// was made, then the total. Every cell is the words a reader sees in it, one line of them after another.
const sumTable = (cdp) => run(cdp, () => {
  const words = (el) => el.innerText.split("\n").map((s) => s.trim()).filter(Boolean).join(" | ");
  const micros = (metric) => Number(document.querySelector(`#pricing-sum tfoot [data-metric='${metric}']`)?.dataset.micros ?? NaN);
  return {
    heads: [...document.querySelectorAll("#pricing-sum thead th")].map((th) => th.textContent),
    lines: [...document.querySelectorAll("#pricing-sum tbody tr")].map((tr) => [tr.querySelector("th").firstChild.textContent, tr.querySelector("th .sub")?.textContent ?? null, ...[...tr.querySelectorAll("td")].map(words)]),
    total: [...document.querySelectorAll("#pricing-sum tfoot td")].map(words),
    micros: micros("sum-usd-micros"), overage: micros("sum-overage-usd-micros"),
    columns: ["overage", "prepaid"].map((rate) => [...document.querySelectorAll(`#pricing-sum tbody .at-${rate} .num`)].reduce((a, n) => a + Number(n.dataset.micros), 0)),
    ms: [...document.querySelectorAll("#pricing-sum tbody tr td:nth-child(2) .num")].map((n) => Number(n.title.replace(/[^0-9]/g, ""))),
  };
});
// What each block says of the cost, for a report with one estimate: no rate is named anywhere outside the notes and
// the published rate sheet, which are the same for every report.
const RATE_WORDS = /\boverage\b|\bprepaid\b|as published/i;
const saidOfRates = (cdp) => run(cdp, () => {
  const shown = [...document.getElementById("main").children].filter((s) => s.id !== "method").map((s) => {
    const sheet = s.querySelector(".sheet");
    sheet?.setAttribute("hidden", "");
    const words = `${s.innerText} ${[...s.querySelectorAll("[title]")].map((n) => n.title).join(" ")}`;
    sheet?.removeAttribute("hidden");
    return words;
  });
  return shown.join(" ");
});
const GITHUB_NOTE = "self-hosted, larger or unrecognised runners";

test("the cost adds up by runner size, at rates it names and links to, with nothing guessed for older runs", async () => {
  const { cdp, problems, logged, requests } = await open(pages.priced);
  await clean(cdp, problems, logged, requests);
  // Each size at both of Namespace's rates, with the minutes and the rate that made each amount. What is the same at
  // both, GitHub's runners and an amount with no size recorded, is in both columns, so each adds up to its own total.
  const sum = await sumTable(cdp);
  assert.deepEqual(sum.heads, ["Runner", "Saved", "With Namespace at overage rates", "With Namespace at prepaid rates"]);
  assert.deepEqual(sum.lines, [
    ["GitHub-hosted Linux x64", null, "30 m", "$0.18 | 30 min × $0.006", "$0.18 | 30 min × $0.006"],
    ["Namespace Linux amd64 2x4", "2 vCPU, 4 GB", "13 m 9 s", "$0.0395 | 13.15 min × $0.003", "$0.0263 | 13.15 min × $0.002"],
    ["Namespace Linux amd64 8x16", "8 vCPU, 16 GB", "30 m", "$0.36 | 30 min × $0.012", "$0.24 | 30 min × $0.008"],
    ["Runner size not recorded", "older run attempts, at their published amount in both", "10 m", "$0.04 | as published", "$0.04 | as published"],
    ["No published rate", GITHUB_NOTE, "2 m", "Not priced", "Not priced"],
  ]);
  // The lines come to the totals, and those are the headline's own figures and time.
  assert.equal(sum.ms.reduce((a, b) => a + b, 0), realized(PRICED));
  assert.deepEqual([costMicros(PRICED), overMicros(PRICED), legacyMicros(PRICED)], [486300, 619450, 40000]);
  assert.deepEqual([sum.total, sum.overage, sum.micros, sum.columns], [["1h, 25m", "$0.6195", "$0.4863"], 619450, 486300, [619450, 486300]]);
  assert.deepEqual(await tileOf(cdp), [[["$0.6195", "With Namespace at overage rates"], 619450, true], [["$0.4863", "With Namespace at prepaid rates"], 486300, false]]);
  assert.equal(await textOf(cdp, "cost-note"), "for 98% of Saved; the rest is not priced. Both include $0.04 with no runner size recorded, kept as published.");
  assert.equal(await run(cdp, () => document.getElementById("pricing-note").innerText),
    "A report cannot tell which Namespace rate applied, so it prices the same minutes at both. Once a plan's included minutes are used, read the overage figures. Either way this is command time at published rates, not an invoice.");
  assert.equal(await run(cdp, () => document.querySelector("#pricing-sum .more-note").textContent),
    "Each run attempt's amount is rounded down to a millionth of a dollar for each runner size before they are added up, so a line can come to a little less than its minutes times its rate.");
  // The headline leads here, and the rates stand beside the sum with the pages they come from.
  assert.deepEqual(await run(cdp, () => { const a = document.getElementById("cost-how"); return [a.textContent, a.getAttribute("href"), a.hidden]; }), ["How it adds up", "#pricing", false]);
  const sheet = await run(cdp, () => Object.fromEntries([...document.querySelectorAll(".rate-table tbody tr")].map((tr) => [tr.querySelector("th").firstChild.textContent.trim(), [...tr.querySelectorAll("td")].map((td) => td.textContent)])));
  const named = {
    "github-linux-arm64": "GitHub-hosted Linux arm64", "github-linux-slim": "GitHub-hosted Linux slim", "github-linux-x64": "GitHub-hosted Linux x64", "github-macos": "GitHub-hosted macOS",
    "github-windows-arm64": "GitHub-hosted Windows arm64", "github-windows-x64": "GitHub-hosted Windows x64",
    "namespace-linux-amd64-2x4": "Namespace Linux amd64 2x4", "namespace-linux-amd64-4x8": "Namespace Linux amd64 4x8", "namespace-linux-amd64-8x16": "Namespace Linux amd64 8x16",
  };
  const price = (rate) => `$${(rate / 1e6).toFixed(3)}`;
  for (const [key, rate] of Object.entries(RATES)) assert.deepEqual(sheet[named[key]], key.startsWith("github-") ? [price(rate), "free"] : [price(OVERAGE[key]), price(rate)], key);
  // Namespace's go by plan and GitHub's by repository, so each has a table with its own columns. A unit's price times
  // the units a size uses in a minute is that size's rate.
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll(".rate-table")].map((t) => [...t.tHead.rows[0].cells].map((c) => c.textContent))), [
    ["Namespace runner", "Overage", "Prepaid"], ["GitHub-hosted runner", "Private repository", "Public repository"],
  ]);
  assert.equal(await run(cdp, () => document.querySelector(".sheet .more-note").textContent), "Namespace prices a unit at $0.0015 in overage, past the minutes a plan includes, and at $0.001 prepaid.");
  const units = await run(cdp, () => [...document.querySelectorAll(".rate-table")[0].querySelectorAll("tbody .sub")].map((s) => Number(s.textContent.match(/, (\d+) units a minute$/)[1])));
  assert.deepEqual(units.map((n) => [n * 1500, n * 1000]), Object.keys(OVERAGE).map((key) => [OVERAGE[key], RATES[key]]));
  assert.deepEqual(sheet["Any other runner"], ["not priced", "not priced"]);
  assert.equal(Object.keys(sheet).length, Object.keys(RATES).length + 1, "the sheet lists every size with a rate and no other");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll(".sheet a")].map((a) => [a.textContent, a.href])), [
    ["Namespace rates", "https://namespace.so/pricing#shape-unit-minutes"], ["GitHub runner rates", "https://docs.github.com/en/billing/reference/actions-runner-pricing"],
  ]);
  await shotOf(cdp, "cost-sum", "#pricing");
  // A public report: GitHub's own runners are free, which their line says, and the older half of the history stays whole.
  const history = await open(pages.history);
  const whole = await sumTable(history.cdp);
  const { lines } = whole;
  assert.deepEqual(lines.find(([name]) => name === "GitHub-hosted Linux x64").slice(1, 2), ["free for public repositories"]);
  assert.match(lines.find(([name]) => name === "GitHub-hosted Linux x64")[3], / min × \$0$/);
  const legacy = measured(ALL).filter((r) => !r.breakdown);
  const line = lines.find(([name]) => name === "Runner size not recorded");
  assert.ok(legacy.length > 0 && line);
  assert.deepEqual(await run(history.cdp, () => [...document.querySelectorAll("#pricing-sum tr.legacy [data-micros]")].map((n) => Number(n.dataset.micros))), [costMicros(legacy), costMicros(legacy)]);
  assert.deepEqual([whole.overage, whole.micros, whole.columns], [overMicros(ALL), costMicros(ALL), [overMicros(ALL), costMicros(ALL)]]);
});

test("one attempt's own page shows its jobs and how its cost was made", async () => {
  const { cdp, problems, logged, requests } = await open(pages.pricedRun, ADDRESS.pricedRun);
  await clean(cdp, problems, logged, requests);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#section-links a")].map((a) => [a.textContent, a.getAttribute("href")])), [
    ["Summary", "#attempt-summary"], ["Jobs and commands", "#attempt-jobs"], ["Command timing", "#attempt-commands"], ["Cost", "#pricing"], ["How it's counted", "#method"],
  ]);
  // Its overage is worked out in the page from the record's own sizes, as the service works out a report's.
  const sum = await sumTable(cdp);
  assert.deepEqual(sum.lines, [
    ["GitHub-hosted Linux x64", null, "30 m", "$0.18 | 30 min × $0.006", "$0.18 | 30 min × $0.006"],
    ["Namespace Linux amd64 8x16", "8 vCPU, 16 GB", "30 m", "$0.36 | 30 min × $0.012", "$0.24 | 30 min × $0.008"],
  ]);
  assert.deepEqual([sum.total, sum.overage, sum.micros], [["1h", "$0.54", "$0.42"], 540000, 420000]);
  assert.deepEqual(await tileOf(cdp), [[["$0.54", "With Namespace at overage rates"], 540000, true], [["$0.42", "With Namespace at prepaid rates"], 420000, false]]);
  assert.equal(await textOf(cdp, "cost-note"), "an estimate at published rates, not a bill", "every size of it is recorded and has a rate");
  const facts = await factsOf(cdp);
  assert.deepEqual(facts["Estimated cost saved"], [
    ["Total", "overage $0.54 prepaid $0.42"], ["GitHub-hosted Linux x6430 m", "$0.18"], ["Namespace Linux amd64 8x1630 m", "overage $0.36 prepaid $0.24"], ["Priced time", "1h"], ["Saved, not priced", "0 s"],
  ]);
  assert.deepEqual([(await jobsOf(cdp)).total, (await jobsOf(cdp)).cover], ["1 job", ""]);
  // The report's own row for it says the same.
  const listed = await open(pages.priced);
  assert.deepEqual(await costsOf(listed.cdp, `#rows tr.run[data-key="${keyOf(PRICED[1])}"] .c-cost`), [[[["overage", 540000], ["prepaid", 420000]], null, null]]);
});

test("each breakdown prices its own group of runs at overage and prepaid rates", async () => {
  const history = await open(pages.history);
  const sums = (rows) => (rows.some((r) => overageOf(r) !== null) ? [[["overage", overMicros(rows)], ["prepaid", costMicros(rows)]], null, null] : [[], String(costMicros(rows)), null]);
  const groups = { source: (r) => r.run.ref_kind, workflow: (r) => r.run.workflow_id, pr: (r) => r.run.pr_number, branch: (r) => (r.run.ref_kind === "branch" ? r.branch : null) };
  for (const [name, keyIn] of Object.entries(groups)) {
    const by = Map.groupBy(ALL.filter((r) => keyIn(r) !== null), (r) => String(keyIn(r)));
    const lines = FIXTURES.history.summary[`by_${name}`].filter((g) => g.measured);
    assert.ok(lines.length > 0, name);
    assert.deepEqual(await costsOf(history.cdp, `#by-${name} td.c-cost:not([colspan])`), lines.map((g) => sums(by.get(g.key))), `by ${name}`);
  }
  assert.ok(FIXTURES.history.summary.by_pr.some((g) => !Object.hasOwn(g, "overage_added")), "a line with nothing to price again is among them");
});

test("overage leads and prepaid stands beside it in the totals, the runs and their details", async () => {
  const { cdp, problems, logged, requests } = await open(pages.priced);
  await clean(cdp, problems, logged, requests);
  const tally = Object.entries(await tallyLines(cdp)).filter(([name]) => /cost|size/i.test(name));
  assert.deepEqual(tally, [
    ["Est. cost saved, overage", ["$0.6195", "with Namespace at overage rates; for 98% of Saved; the rest is not priced"]],
    ["Est. cost saved, prepaid", ["$0.4863", "with Namespace at prepaid rates, for the same time"]],
    ["Runner size not recorded", ["$0.04", "part of both estimates, at its published amount"]],
  ]);
  assert.equal(await textOf(cdp, "where-note"), "Select a name to show only its runs. A cost given once is the same in both estimates.");
  // A run with only Namespace time, one with some of GitHub's, one with no size recorded and one with no rate at all.
  assert.deepEqual(await costsOf(cdp, "#rows tr.run .c-cost"), PRICED.slice().sort(newest).map(costsIn));
  assert.deepEqual(PRICED.map(costsIn), [
    [[["overage", 37200], ["prepaid", 24800]], null, null], [[["overage", 540000], ["prepaid", 420000]], null, null], [[], "40000", "as published"], [[], null, null], [[["overage", 2250], ["prepaid", 1500]], null, null],
  ]);
  // The chart of runs says the same of the one pointed at, and an opened row has each size at both rates.
  await run(cdp, (k) => document.querySelector(`#plot-runs .slot[data-key="${k}"]`).dispatchEvent(new PointerEvent("pointerenter")), keyOf(PRICED[1]));
  assert.match(await textOf(cdp, "readout-runs"), /, est\. \$0\.54 with Namespace at overage rates and \$0\.42 at prepaid rates \(/);
  await press(cdp, `#rows tr.run[data-key="${keyOf(PRICED[1])}"] .toggle`);
  assert.deepEqual((await factsOf(cdp))["Estimated cost saved"].slice(0, 3), [["Total", "overage $0.54 prepaid $0.42"], ["GitHub-hosted Linux x6430 m", "$0.18"], ["Namespace Linux amd64 8x1630 m", "overage $0.36 prepaid $0.24"]]);
  await shotOf(cdp, "overage-runs", "#ledger");
  // Each amount is rounded down on its own: two runs of 50 ms come to 4 millionths, not 3 or 5.
  const floors = await open(pages.floors);
  assert.deepEqual((await tileOf(floors.cdp)).map(([, micros]) => micros), [4, 2]);
  assert.deepEqual(await costsOf(floors.cdp, "#rows tr.run .c-cost"), [[[["overage", 2], ["prepaid", 1]], null, null], [[["overage", 2], ["prepaid", 1]], null, null]]);
});

test("a report with no Namespace time has one estimate and says nothing of rates it did not use", async () => {
  // GitHub's runners alone, runs from before sizes were recorded, and nothing measured.
  for (const [name, cost] of [["github", 160000], ["untimed", costMicros(UNTIMED)], ["noneMeasured", 0]]) {
    const { cdp, problems, logged, requests } = await open(pages[name]);
    await clean(cdp, problems, logged, requests);
    const tile = await tileOf(cdp);
    assert.deepEqual([tile.length, tile[0][0].length, tile[0][1], tile[0][2]], [1, 1, cost, true], name);
    assert.doesNotMatch(await saidOfRates(cdp), RATE_WORDS, name);
    assert.equal(await run(cdp, () => document.querySelectorAll(".over, .pre, .kept, #pricing-overage").length), 0, name);
    assert.ok(Object.hasOwn(await tallyLines(cdp), "Estimated cost saved"), name);
    assert.ok((await textOf(cdp, "ledger-note")).length > 0 && !RATE_WORDS.test(await textOf(cdp, "ledger-note")), name);
  }
  const { cdp } = await open(pages.github);
  const sum = await sumTable(cdp);
  assert.deepEqual([sum.heads, sum.lines, sum.total], [["Runner", "Saved", "Minutes × rate", "Est. cost"],
    [["GitHub-hosted Linux arm64", null, "8 m", "8 min × $0.005", "$0.04"], ["GitHub-hosted Linux x64", null, "20 m", "20 min × $0.006", "$0.12"]], ["28 m", "", "$0.16"]]);
});

test("a service from before overage is still read, with the published estimate alone, until one that has it answers", async () => {
  // The page came from a newer service than the one that answers its first two questions, as while one is replacing the other.
  const older = service(PRICED, { mode: "private", older: true });
  const { cdp, live, problems, logged, requests } = await openLive("priced", { rows: PRICED, mode: "private", reply: (n) => (n <= 2 ? older.answer({ url: live.wire.at(-1).url, method: "GET", headers: { "x-stoop-rates": live.wire.at(-1).rates } }) : undefined) });
  assert.equal((await tileOf(cdp)).length, 2);
  await setField(cdp, "#f-gaps", false);
  await setField(cdp, "#f-source", "branch");
  assert.equal(await noticeOf(cdp), null, "its answer is not refused");
  assert.deepEqual(await tileOf(cdp), [[["$0.4863"], 486300, true]]);
  const sum = await sumTable(cdp);
  assert.deepEqual([sum.heads, sum.lines, sum.total], [["Runner", "Saved", "Minutes × rate", "Est. cost"], [
    ["GitHub-hosted Linux x64", null, "30 m", "30 min × $0.006", "$0.18"],
    ["Namespace Linux amd64 2x4", "2 vCPU, 4 GB, prepaid rate", "13 m 9 s", "13.15 min × $0.002", "$0.0263"],
    ["Namespace Linux amd64 8x16", "8 vCPU, 16 GB, prepaid rate", "30 m", "30 min × $0.008", "$0.24"],
    ["Runner size not recorded", "older run attempts, priced when they were published", "10 m", "size and rate not kept", "$0.04"],
    ["No published rate", GITHUB_NOTE, "2 m", "not priced", "Not priced"],
  ], ["1h, 25m", "", "$0.4863"]]);
  // Its runs say no more than its totals do, though each has the sizes to work overage out from.
  assert.equal(await run(cdp, () => document.querySelectorAll(".over, .pre, .kept").length), 0);
  await press(cdp, "#runs .sort[data-sort='cost']");
  await answered(cdp);
  assert.match(await textOf(cdp, "ledger-note"), /^Runs 1 to 5 of 5, highest estimated cost first\. /);
  await press(cdp, "#f-clear");
  await answered(cdp);
  assert.deepEqual((await tileOf(cdp)).map(([, micros]) => micros), [619450, 486300], "the newer service answered");
  assert.match(await textOf(cdp, "ledger-note"), /^Runs 1 to 5 of 5, highest estimated cost at overage rates first\. /);
  assert.deepEqual(live.asked(), ["page=1&source=branch", "page=1&source=branch&sort=cost", "page=1&sort=cost"]);
  assert.deepEqual(live.wire.map((w) => w.rates), ["overage", "overage", "overage"]);
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("an overage estimate outside the service's closed shape is refused, and so is one that does not add up", async () => {
  const REFUSAL = "This report's data did not match the expected format, so nothing is shown.";
  const good = report(PRICED, {}, { mode: "private" });
  const { all, last30, days } = good.summary;
  assert.deepEqual(all.overage, { added: 133150, classes: [
    { class: "namespace-linux-amd64-2x4", usd_micros_per_minute: 3000, realized_ms: 789001, usd_micros: 39450 }, { class: "namespace-linux-amd64-8x16", usd_micros_per_minute: 12000, realized_ms: 1800000, usd_micros: 360000 },
  ] });
  assert.deepEqual(last30.overage, all.overage);
  assert.deepEqual(days.map((d) => d.totals.overage?.added ?? null), [12400, 120000, null, null, 750]);
  const both = (s, fn) => { fn(s.all.overage); fn(s.last30.overage); };
  for (const [name, fn] of Object.entries({
    "null in its place": (s) => { s.all.overage = null; },
    "a key of its own": (s) => { s.all.overage.rate = 3000; },
    "no sizes": (s) => { both(s, (o) => { o.classes = []; o.added = 0; }); },
    "a size left out": (s) => { both(s, (o) => { o.classes.pop(); o.added = 13150; }); },
    "one of GitHub's sizes": (s) => { both(s, (o) => o.classes.unshift({ ...s.all.classes[0] })); },
    "the prepaid rate": (s) => { both(s, (o) => { o.classes[0].usd_micros_per_minute = 2000; }); },
    "another time for a size": (s) => { both(s, (o) => { o.classes[0].realized_ms += 1; }); },
    "an amount rounded up": (s) => { both(s, (o) => { o.classes[0].usd_micros += 1; o.added += 1; }); },
    "an amount under the published one": (s) => { both(s, (o) => { o.classes[0].usd_micros = 26299; o.added = 119999; }); },
    "more added than its sizes come to": (s) => { both(s, (o) => { o.added += 1; }); },
    "a last 30 days without it": (s) => { delete s.last30.overage; },
    "a day without it": (s) => { delete s.days[0].totals.overage; },
    "a day with it and no Namespace time": (s) => { s.days[2].totals.overage = { added: 0, classes: [] }; },
    "a line that adds more than the whole report": (s) => { s.by_source[0].overage_added = s.all.overage.added + 1; },
    "a line that adds less than nothing": (s) => { s.by_source[0].overage_added = -1; },
    "a line with part of a millionth": (s) => { s.by_source[0].overage_added = 0.5; },
    "a line with null": (s) => { s.by_source[0].overage_added = null; },
    "a line of a report that has none": (s) => { for (const t of [s.all, s.last30, ...s.days.map((d) => d.totals)]) delete t.overage; },
  })) {
    const copy = structuredClone(good);
    fn(copy.summary);
    const { cdp, problems } = await open(mirror(copy));
    assert.deepEqual(problems, [], name);
    assert.equal(await textOf(cdp, "main"), REFUSAL, name);
  }
  // Untouched it is drawn, and so is the same report from a service that says nothing of overage anywhere.
  for (const [body, figures] of [[good, [619450, 486300]], [reportBackend({ repo: REPO, mode: "private", rows: PRICED, now: NOW_S }).view({}, false), [486300]]]) {
    const { cdp } = await open(mirror(body));
    assert.deepEqual((await tileOf(cdp)).map(([, micros]) => micros), figures);
  }
});

test("two estimates fit every screen, each figure under the one before it", async () => {
  for (const [name, view, wide, dark] of [
    ["priced", DESKTOP], ["priced", { width: 1001, height: 900, mobile: false }], ["priced", { width: 768, height: 1024, mobile: false }, true], ["priced", MOBILE], ["priced", SMALL, true, true],
    ["history", MOBILE], ["history", SMALL, true], ["pricedRun", DESKTOP], ["pricedRun", MOBILE], ["pricedRun", SMALL, true, true],
  ]) {
    const { cdp, problems, logged, requests } = await open(pages[name], ADDRESS[name] ?? HISTORY, view, { dark });
    if (wide) await wideFaces(cdp);
    const label = `${name} at ${view.width}${wide ? " in wide faces" : ""}`;
    assert.equal((await tileOf(cdp)).length, 2, label);
    const o = await overflow(cdp);
    assert.ok(o.page <= o.vw, `${label}: the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
    assert.deepEqual(o.out, [], `${label}: elements leave the screen`);
    assert.deepEqual(await spill(cdp, "#cost-tile .at, #cost-tile .unit, #pricing-note, .sum-table .calc, .sum-table .sub, .rate-table th, .more-note, #tally dt, #tally .why"), [], `${label}: words leave their box`);
    const fit = await run(cdp, () => {
      const shown = (s, host = document) => [...host.querySelectorAll(s)].filter((n) => n.getClientRects().length);
      const right = (n) => Math.round(n.getBoundingClientRect().right * 2) / 2;
      // The figures of one cell or column that do not end where the others do.
      const ragged = (list) => (new Set(list.map(right)).size > 1 ? list.map((n) => `${n.textContent} ${right(n)}`) : []);
      const cells = shown(".c-cost, .facts dd").filter((c) => c.querySelector(".over")).flatMap((c) => ragged(shown(".num", c)));
      const columns = [".at-overage", ".at-prepaid"].flatMap((c) => ragged(shown(`.sum-table ${c} :is(.num, .na)`)));
      // Words of neighbouring cells that run into each other.
      const met = [...document.querySelectorAll(".sum-table tbody tr, .sum-table tfoot tr, .rate-table tr")].flatMap((tr) => {
        const words = [...tr.cells].filter((c) => c.getClientRects().length && !c.closest(".sum-table.two thead")).map((c) => { const r = document.createRange(); r.selectNodeContents(c); return [c, [...r.getClientRects()].filter((b) => b.width > 1)]; });
        return words.flatMap(([a, p], i) => words.slice(i + 1).filter(([, q]) => p.some((x) => q.some((y) => x.left < y.right - 0.5 && y.left < x.right - 0.5 && x.top < y.bottom - 0.5 && y.top < x.bottom - 0.5))).map(([b]) => `${a.textContent.slice(0, 24)} / ${b.textContent.slice(0, 24)}`));
      });
      const small = shown("#cost-tile *, #pricing *, .over *, .pre *, .kept").filter((n) => !n.closest("svg, .vh, thead") && n.childElementCount === 0 && n.textContent.trim() && parseFloat(getComputedStyle(n).fontSize) < 12).map((n) => n.textContent);
      const [first, second] = shown("#cost-tile .figure [data-micros]").map((n) => [n.getBoundingClientRect(), parseFloat(getComputedStyle(n).fontSize)]);
      return { cells, columns, met, small, led: first[0].bottom <= second[0].top + 1 && first[1] > second[1] * 1.25 };
    });
    assert.deepEqual(fit, { cells: [], columns: [], met: [], small: [], led: true }, label);
    await clean(cdp, problems, logged, requests);
    await shotOf(cdp, `overage-${name}-${view.width}${wide ? "-wide" : ""}-top`, "#top");
    await shotOf(cdp, `overage-${name}-${view.width}${wide ? "-wide" : ""}-cost`, "#pricing");
  }
});

test("every report's tab has the Stoop icon, from the page itself", async () => {
  for (const name of ["history", "private", "priced", "single", "empty"]) {
    const { cdp, problems, logged, requests } = await open(pages[name], ADDRESS[name] ?? HISTORY);
    const icon = await run(cdp, async () => {
      const links = [...document.querySelectorAll("link")];
      const image = new Image();
      image.src = links[0].href;
      await image.decode();
      return { links: links.map((l) => [l.rel, l.type, l.getAttribute("sizes"), l.getAttribute("href")]), size: [image.naturalWidth, image.naturalHeight] };
    });
    assert.deepEqual(icon, { links: [["icon", "image/png", "32x32", ICON]], size: [32, 32] }, name);
    // Decoding it under the page's own policy breaks nothing, and asks for nothing.
    await clean(cdp, problems, logged, requests);
  }
});

test("a breakdown outside the service's closed shape is refused, as the service refuses it", async () => {
  const REFUSAL = "This report's data did not match the expected format, so nothing is shown.";
  const good = report(PRICED, {}, { mode: "private" });
  const at = good.rows.findIndex((r) => r.breakdown?.classes?.length === 2);
  const spoil = (fn) => {
    const copy = structuredClone(good);
    fn(copy.rows[at], copy);
    return mirror(copy);
  };
  for (const [name, fn] of Object.entries({
    "null breakdown": (r) => { r.breakdown = null; },
    "a job's own id": (r) => { r.breakdown.job_ids = [1]; },
    "a missing outcome": (r) => { delete r.breakdown.jobs.other; },
    "a negative count": (r) => { r.breakdown.jobs.full = -1; },
    "more jobs than the run had": (r) => { r.breakdown.jobs.other = 5; },
    "jobs that ran in full with no command that ran": (r) => { r.totals.ran = 0; r.totals.commands = 2; },
    "saved in jobs not launched, and none": (r) => { r.savings.planner_ms = r.savings.post_launch_ms; r.savings.post_launch_ms = 0; },
    "an unknown runner size": (r) => { r.breakdown.classes[0].class = "github-linux-x128"; },
    "a size named twice": (r) => { r.breakdown.classes[1] = { ...r.breakdown.classes[0] }; },
    "sizes out of order": (r) => { r.breakdown.classes.reverse(); },
    "a rate that is not published": (r) => { r.breakdown.classes[0].usd_micros_per_minute = 7000; },
    "an amount rounded up": (r) => { r.breakdown.classes[0].usd_micros += 1; r.cost.usd_micros += 1; },
    "sizes that miss some of the cost": (r) => { r.breakdown.classes.pop(); },
    "an older rate sheet": (r) => { r.cost.rates = "stoop-rates/1"; },
    "a version 1 record": (r, h) => { h.rows[at] = { ...ALL.find((x) => x.v === 1), mode: "private", breakdown: r.breakdown }; },
  })) {
    const { cdp, problems } = await open(spoil(fn));
    assert.deepEqual(problems, [], name);
    assert.equal(await textOf(cdp, "main"), REFUSAL, name);
  }
  // The same report untouched is drawn, so each refusal above is the shape's.
  const { cdp } = await open(spoil(() => {}));
  assert.equal(await textOf(cdp, "cost"), "$0.4863");
});

test("a report whose shape or totals are not the service's own draws nothing but the refusal", async () => {
  const REFUSAL = "This report's data did not match the expected format, so nothing is shown.";
  const good = report(ALL);
  for (const [name, fn] of Object.entries({
    "a record with a field of its own": (h) => { h.rows[0].job_names = ["build"]; },
    "a field beside the report's": (h) => { h.total = 1; },
    "no count of names not found": (h) => { delete h.unlabeled; },
    "a page past the last": (h) => { h.page = 9; },
    "more runs than a page": (h) => { h.rows.push(...structuredClone(SORTED.slice(20, 21))); },
    "a page short of one of its runs": (h) => { h.rows.pop(); },
    "an empty page with runs in view": (h) => { h.rows = []; },
    "fewer pages than its runs fill": (h) => { h.pages -= 1; },
    "a page number its place is not on": (h) => { h.offset = 30; h.rows = h.rows.slice(10); },
    "an order it does not know": (h) => { h.query.sort = "jobs"; },
    "no figures": (h) => { h.summary = null; },
    "Saved that is not Full minus Ran": (h) => { h.summary.all.with += 1; },
    "a cost its sizes do not come to": (h) => { h.summary.all.legacy_usd_micros += 1; },
    "more matching than kept": (h) => { h.summary.kept = 3; },
    "days out of order": (h) => { h.summary.days.reverse(); },
    "nine lines of a breakdown": (h) => { h.summary.by_pr.push({ ...h.summary.by_pr[0], key: "1" }); },
    "the older shape": (h) => { for (const k of ["page", "pages", "query", "summary", "unlabeled"]) delete h[k]; h.schema = "stoop.hosted.history/1"; h.next = null; },
    "a place past the end": (h) => { h.offset = 999; },
  })) {
    const copy = structuredClone(good);
    fn(copy);
    const { cdp, problems } = await open(mirror(copy));
    assert.deepEqual(problems, [], name);
    assert.equal(await textOf(cdp, "main"), REFUSAL, name);
  }
  // A run's own page takes the one record and nothing else.
  for (const [name, body] of Object.entries({
    "two records": { ...FIXTURES.single, rows: [SINGLE, SORTED[0]] }, "another run's record": attempt(SORTED[0]), "a cursor": { ...FIXTURES.single, next: "c2" }, "a whole report": good,
  })) {
    const { cdp } = await open(mirror(body), ADDRESS.single);
    assert.equal(await textOf(cdp, "main"), REFUSAL, name);
  }
});

test("the headline names the filters it covers, and every block of totals says the same", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  assert.match(await scopeOf(cdp), new RegExp(`^124 run attempts started from .+ \\(UTC\\)\\. ${escapeRe(NO_FILTERS)} ${escapeRe(COVERAGE)} Gross: `));
  await setField(cdp, "#f-source", "pull_request");
  const prs = SORTED.filter((r) => r.run.ref_kind === "pull_request");
  assert.match(await scopeOf(cdp), new RegExp(`^${prs.length} of 124 run attempts match the filters, started from .+ \\(UTC\\)\\. Filters: Pull requests\\. ${escapeRe(COVERAGE)}`));
  await setField(cdp, "#f-workflow", "101");
  await setField(cdp, "#f-query", "feature");
  const some = searched(prs.filter((r) => r.run.workflow_id === 101), "feature");
  assert.ok(some.length > 0 && some.length < prs.length);
  const words = `${some.length} of 124 run attempts match the filters, started .+ \\(UTC\\)\\. Filters: Pull requests, workflow CI, “feature”\\. ${escapeRe(COVERAGE)}`;
  assert.match(await scopeOf(cdp), new RegExp(`^${words} Gross: `));
  // The blocks of totals below say the same: which attempts, under which filters, and how far they reach.
  const covers = await coversOf(cdp);
  assert.deepEqual(covers.map(([block]) => block), ["overview", "where", "trend", "pricing", "worth"]);
  assert.ok(covers.every(([, w]) => w === covers[0][1]), JSON.stringify(covers));
  assert.match(covers[0][1], new RegExp(`^${words}$`));
  // With nothing matching, it still says what was asked for, and how much is kept.
  await setField(cdp, "#f-query", "no-such-branch");
  assert.equal(await scopeOf(cdp), `No run attempt matches the filters. 124 run attempts are kept. Filters: Pull requests, workflow CI, “no-such-branch”. ${COVERAGE}`);
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await press(cdp, "#f-clear");
  await answered(cdp);
  assert.match(await scopeOf(cdp), new RegExp(`^124 run attempts started from .+\\. ${escapeRe(NO_FILTERS)}`));
  assert.equal(live.wire.length, 5);
  await clean(cdp, problems, logged, requests, live.allowed);
});

const WINDOW = "Last 30 UTC days, from 21 Nov to 20 Dec 2026: ";
const BADGE = "The README badge is a different measurement: saved time after Stoop's own overhead is taken off, from Stoop Metrics, over CI jobs only.";

test("the last 30 UTC days show at once, on the service's own 30 dates and not the reader's clock", async () => {
  // The window is the 30 dates that end today by the service's clock, and an attempt belongs to the day it started: a
  // minute before the first date is outside it, and so is tomorrow. The reader's clock here is years ahead.
  assert.equal(FIRST * 86400, Date.parse("2026-11-21T00:00:00Z") / 1000);
  assert.equal(realized([EDGE.today, EDGE.first]), 55000);
  const { cdp, problems, logged, requests } = await open(pages.windowAll);
  assert.equal(await run(cdp, () => new Date().getUTCFullYear()), 2031);
  assert.equal(await run(cdp, () => document.getElementById("window").hidden), false);
  assert.deepEqual(await windowLines(cdp), [`${WINDOW}55 s saved, gross, from 2 run attempts. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(cdp, "#window-saved"), 55000);
  assert.equal(await exactOf(cdp, "#window-saved"), 55000);
  assert.equal(await exactOf(cdp, "#saved"), realized(EDGES), "the headline still covers everything kept");
  assert.doesNotMatch(await wordsOf(cdp), NET);
  await clean(cdp, problems, logged, requests);
  // Over the whole history, from the first answer: the attempts that started on those dates, counted only where a
  // command has both timings, with how many that is and how many were left out.
  const inside = ALL.filter((r) => utcDay(r.run.started_at) >= FIRST && utcDay(r.run.started_at) <= TODAY);
  const paired = measured(inside);
  assert.ok(paired.length > 0 && paired.length < inside.length && inside.length < ALL.length && inside.length > PAGE);
  const history = await open(pages.history);
  assert.equal(await msOf(history.cdp, "#window-saved"), realized(paired));
  assert.equal((await windowLines(history.cdp))[0], `${WINDOW}${await textOf(history.cdp, "window-saved")} saved, gross, from ${paired.length} of ${inside.length} run attempts; ${inside.length - paired.length} have no command with both timings and are left out. ${NO_FILTERS}`);
  // A run's own page has none.
  const single = await open(pages.single, ADDRESS.single);
  assert.equal(await run(single.cdp, () => document.getElementById("window").hidden), true);
});

test("the 30 day line follows the filters, and names them", async () => {
  const { cdp } = await openLive("windowAll");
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
  const mixed = await openLive("windowMixed");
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
  // Every command ran, so Full and Ran are the same and Saved is a measured 0.
  assert.deepEqual([MIX.zero.comparison.matched, MIX.zero.comparison.without_ms === MIX.zero.comparison.with_ms, MIX.zero.savings.realized_ms], [1, true, 0]);
  const zero = await open(pages.windowZero);
  assert.deepEqual(await windowLines(zero.cdp), [`${WINDOW}0 s saved, gross, from 1 run attempt. ${NO_FILTERS}`, BADGE]);
  assert.equal(await msOf(zero.cdp, "#window-saved"), 0);
  assert.equal(await exactOf(zero.cdp, "#window-saved"), 0);
  // A measured zero beside an attempt without timings: the zero counts, the other is left out.
  const both = await open(pages.windowZeroMixed);
  assert.deepEqual(await windowLines(both.cdp), [`${WINDOW}0 s saved, gross, from 1 of 2 run attempts; 1 has no command with both timings and is left out. ${NO_FILTERS}`, BADGE]);
});

test("a long workflow name or branch search stays inside the headline, the statements, the notices and the 30 day line on a narrow screen", async () => {
  assert.equal(LONG.length, 80);
  const { cdp, live, problems, logged, requests } = await openLive("longNames", { view: SMALL, reply: (n) => (n === 5 ? plain(503, "unavailable") : undefined) });
  await wideFaces(cdp);
  const inScope = "#scope, .covers, #window p, #filtered p, #ledger-note, #partial, #notice p";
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
  assert.match(await scopeOf(cdp), /^No run attempt matches the filters\. 3 run attempts are kept\. Filters: workflow /);
  await fits("a search that matches nothing");
  // Past 80 characters the page cuts the value short, and what it shows wraps as well.
  await setField(cdp, "#f-query", "q".repeat(120));
  assert.match(await scopeOf(cdp), new RegExp(`“${"q".repeat(79)}…”`));
  await fits("a search of 120 characters");
  await shotOf(cdp, "headline-long-filters-small", "#top");
  // A question that fails says so inside the screen too.
  await setField(cdp, "#f-source", "branch");
  assert.match((await noticeOf(cdp)).words, /the server answered 503/);
  await fits("a notice of a question that failed");
  await shotOf(cdp, "notice-small", "#strip");
  await clean(cdp, problems, logged, requests, live.allowed);
});

// Saved and everything figured from it is gross. The README badge's figure is the one that is net, so a page says the
// word only of it, and only where there is one; a run's own page shows none, whatever its attempt carries.
test("a page says net only of the README badge's figure, and only where it has one", async () => {
  let shown = 0;
  for (const name of Object.keys(pages)) {
    const { cdp, problems } = await open(pages[name], ADDRESS[name] ?? HISTORY);
    const { badge_snapshot: carried = null, badge_live: told } = FIXTURES[name].summary ?? {};
    assert.equal(await run(cdp, () => document.getElementById("reading").hidden), carried === null && told === undefined, name);
    if (carried) {
      shown += 1;
      assert.match(await textOf(cdp, "reading"), NET, name);
      assert.doesNotMatch(await wordsOf(cdp, "#reading"), NET, name);
    } else assert.doesNotMatch(await wordsOf(cdp), NET, name);
    assert.deepEqual(problems, [], name);
    // Every page there is, one at a time: dozens open at once leave the browser too busy to answer.
    await chrome.closePages();
  }
  assert.ok(shown >= BADGE_CASES.length, `${shown} pages showed a figure`);
});

test("energy and carbon need no input: measured Saved at two averages, apart from the shadow, storing nothing", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("history");
  // Nothing to fill in: the section holds no control at all.
  assert.equal(await run(cdp, () => document.querySelectorAll("#worth input, #worth select, #worth textarea, #worth button, #s-watts, #s-grid, .field-error").length), 0);
  // The averages are named beside the figures, and their sources and arithmetic in the notes.
  const assumptions = await run(cdp, () => document.getElementById("assume").innerText);
  assert.match(assumptions, /2-vCPU.*half load.*5\.4\sW.*460\sg\sCO2e per kWh.*US EPA's typical passenger vehicle, about 400\sg\sCO2 a mile/);
  const method = await textOf(cdp, "method");
  for (const part of ["Cloud Carbon Footprint", "1.185", "Ember's 2025", "458.29 g CO2e per kWh", "Our World in Data", "about 400 g of CO2 a mile, the US EPA's estimate", "epa.gov/greenvehicles", "Nothing here was metered."]) {
    assert.ok(method.includes(part), part);
  }
  // Every figure is Saved from measured records only, over every run kept: older records and untimed commands add nothing.
  const ms = realized(ALL);
  const kwh = kwhOf(ms);
  let s = await sumsOf(cdp);
  assert.deepEqual(Object.keys(s), ["Saved", "Energy", "Carbon", "Same as driving", "Historical shadow estimate"]);
  assert.equal(s.Saved[0], `${hoursText(ms)}${NB}h`);
  assert.match(s.Saved[1], new RegExp(` across ${measured(ALL).length} measured runs in view; left out: ${ALL.length - compared(ALL).length} older runs, ${untimedOf(ALL)} untimed commands$`));
  assert.deepEqual(s.Energy, [kwhText(kwh), `${hoursText(ms)} h × 5.4 W ÷ 1,000`]);
  assert.deepEqual(s.Carbon, [co2Text(kwh * GRID_G), `${sig(kwh, 3)} kWh × 460 g CO2e/kWh`]);
  // The drive is those same grams at 400 to the mile: a scale to picture, worked from the line above it.
  assert.ok(kwh * GRID_G < 1000);
  assert.deepEqual(s["Same as driving"], [milesText((kwh * GRID_G) / CAR_G), `${sig(kwh * GRID_G, 3)} g ${TAILPIPE}`]);
  // Rounded, not wrong: the figure drawn is within two significant figures of the arithmetic.
  const drawn = Number(s.Energy[0].replace(`about${NB}`, "").replace(`${NB}kWh`, ""));
  assert.ok(kwh > 0.0001 && Math.abs(drawn - kwh) / kwh <= 0.05, `${s.Energy[0]} for ${kwh} kWh`);
  // The historical shadow estimate is figured the same way and kept apart.
  const shadowKwh = kwhOf(projectedOf(ALL));
  assert.deepEqual(s["Historical shadow estimate"], [`${kwhText(shadowKwh)} · ${co2Text(shadowKwh * GRID_G)}`,
    `The same averages applied to ${hoursText(projectedOf(ALL))} h of historical shadow estimate. Not included above.`]);
  // Filters carry through.
  await setField(cdp, "#f-source", "merge_queue");
  const queued = ALL.filter((r) => r.run.ref_kind === "merge_queue");
  s = await sumsOf(cdp);
  assert.ok(queued.length > 0 && realized(queued) !== ms);
  const least = kwhOf(realized(queued)) * GRID_G;
  assert.deepEqual([s.Energy[0], s.Carbon[0], s["Same as driving"][0]], [kwhText(kwhOf(realized(queued))), co2Text(least), milesText(least / CAR_G)]);
  assert.notEqual(milesText(least / CAR_G), milesText((kwh * GRID_G) / CAR_G), "the drive moves with the filter");
  // A measured zero is 0, energy and carbon too, even beside commands without both timings.
  await setField(cdp, "#f-source", "all");
  await setField(cdp, "#f-query", ALL[105].run.head_sha.slice(0, 8));
  s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy, s.Carbon, s["Same as driving"]],
    [[`0${NB}h`, "0 s across 1 measured run in view"], [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"], [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"], [`0${NB}miles`, `0 g ${TAILPIPE}`]]);
  await setField(cdp, "#f-query", ALL[110].run.head_sha.slice(0, 8));
  s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy[0], s.Carbon[0]], [[`0${NB}h`, "0 s across 1 measured run in view; left out: 2 untimed commands"], `0${NB}kWh`, `0${NB}g${NB}CO2e`]);
  // With no run in view there is nothing to figure.
  await setField(cdp, "#f-query", "no-such-branch");
  assert.deepEqual(await sumsOf(cdp), { Saved: [null, "No run attempts in view, so there is nothing to estimate."] });
  await setField(cdp, "#f-query", "");
  assert.equal(await run(cdp, () => window.localStorage.length + window.sessionStorage.length), 0);
  await clean(cdp, problems, logged, requests, live.allowed);
  await shot(cdp, "history-worth");
  await shotOf(cdp, "worth-close-desktop", "#worth");
  // Past a kilogram, and at one mile exactly: 1,200 g is three miles, and 400 g is one, never "1 miles".
  const far = await sumsOf((await open(pages.threeMiles)).cdp);
  assert.deepEqual([far.Carbon[0], far["Same as driving"]], [`about${NB}1.2${NB}kg${NB}CO2e`, [`about${NB}3${NB}miles`, `1.2 kg ${TAILPIPE}`]]);
  const one = await sumsOf((await open(pages.oneMile)).cdp);
  assert.deepEqual(one["Same as driving"], [`about${NB}1${NB}mile`, `400 g ${TAILPIPE}`]);
});

// The page opens on the falcon in the fog and ends on its branch, once it has gone: the same photograph, turned round
// and closer. It is there to be looked at and for nothing else, so it may cost no words, no figures and no height.
const isShown = (cdp) => run(cdp, () => (document.getElementById("perch")?.getClientRects().length ?? 0) > 0);
// What lies over the picture: the figures anywhere on it, and any words on the branch itself, which runs from 33.5 to
// 53 hundredths of the way across the photograph and from 28 to 55 down it, in from the edge of the page.
const overPicture = (cdp) => run(cdp, () => {
  const img = document.querySelector("#perch img");
  const box = img.getBoundingClientRect();
  const down = parseFloat(getComputedStyle(img).objectPosition.split(" ")[1]);
  const branch = { left: box.right - 0.195 * img.naturalWidth, right: box.right, top: box.top + down + 0.28 * img.naturalHeight, bottom: box.top + down + 0.55 * img.naturalHeight };
  const meets = (r, b) => r.width > 0 && r.height > 0 && r.right > b.left && r.left < b.right && r.bottom > b.top && r.top < b.bottom;
  const figures = [...document.querySelectorAll("main :is(.num, .res, .amt, .big, td, .plot, .stack, .meter, .mini)")].filter((n) => !n.closest(".strip") && meets(n.getBoundingClientRect(), box)).map((n) => n.textContent.slice(0, 30));
  const words = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const at = walk.currentNode.parentElement;
    if (!walk.currentNode.textContent.trim() || at.closest(".strip, .notes dl, script, style, .vh, .skip")) continue;
    const r = document.createRange();
    r.selectNodeContents(walk.currentNode);
    if ([...r.getClientRects()].some((q) => meets(q, branch))) words.push(walk.currentNode.textContent.trim().slice(0, 30));
  }
  return { figures, words };
});
test("the page ends on its opening photograph, sent once, behind no figure and with no height of its own", async () => {
  assert.equal(pages.history.html.split("data:image/webp").length, 2, "the photograph is in the page once");
  const { cdp, live, problems, logged, requests } = await openLive("history");
  await clean(cdp, problems, logged, requests);
  const p = await run(cdp, () => {
    const img = document.querySelector("#perch img");
    const r = img.getBoundingClientRect();
    const [x, y] = getComputedStyle(img).objectPosition.split(" ").map(parseFloat);
    return {
      same: img.src === document.querySelector(".band .plate img").src && img.currentSrc === img.src, quiet: [img.alt, img.parentElement.getAttribute("aria-hidden")],
      top: r.top + scrollY, bottom: r.bottom + scrollY, right: r.right, area: r.width * r.height, spare: [-x, -y, img.naturalWidth + x - r.width, img.naturalHeight + y - r.height],
      page: document.documentElement.scrollHeight, screen: [document.documentElement.clientWidth, document.documentElement.scrollWidth],
    };
  });
  assert.equal(p.same, true, "the head's own photograph");
  assert.deepEqual(p.quiet, ["", "true"], "nothing for a screen reader to read out");
  // Below the first screen, inside the page, and enough of it to be seen: a twentieth of all the page below that
  // screen. Its box is the part in view, with the photograph reaching every edge of it and none hidden past one.
  assert.ok(p.top >= DESKTOP.height && Math.round(p.bottom) <= p.page && p.right <= p.screen[0] && p.screen[1] === p.screen[0], JSON.stringify(p));
  assert.ok(p.area / (DESKTOP.width * (p.page - DESKTOP.height)) >= 0.05, `${p.area} of ${DESKTOP.width * (p.page - DESKTOP.height)}`);
  assert.ok(p.spare.every((v) => v >= 0), `the photograph falls short of its box: ${p.spare}`);
  await shotOf(cdp, "closing-worth", "#worth");
  await run(cdp, () => window.scrollTo(0, document.documentElement.scrollHeight));
  // The notes take the whole width when they are opened, so the picture gives way, and comes back when they close.
  await press(cdp, "#how summary");
  assert.equal(await isShown(cdp), false, "with the notes open");
  await press(cdp, "#how summary");
  assert.equal(await isShown(cdp), true);
  // With no run in view there is nothing for it to stand beside. It is the same picture when the runs come back.
  await setField(cdp, "#f-query", "no-such-branch");
  assert.equal(await isShown(cdp), false, "with no run in view");
  await press(cdp, "#f-clear");
  await answered(cdp);
  assert.deepEqual([await isShown(cdp), await run(cdp, () => document.querySelectorAll("#perch img").length)], [true, 1]);
  await cdp.send("Emulation.setEmulatedMedia", { media: "print" });
  assert.equal(await isShown(cdp), false, "on paper");
  await clean(cdp, problems, logged, requests, live.allowed);
  // Long reports and short ones, where it stands: no figure on it, no words on the branch, in wide faces too, and the
  // page is exactly as tall as it is without it.
  for (const name of ["history", "whereMixed", "noneMeasured", "emptyComparison", "tiny"]) for (const [width, wide] of [[1280, false], [1280, true], [1440, false], [1920, false]]) {
    const at = await open(pages[name], HISTORY, { width, height: 900, mobile: false });
    if (wide) await wideFaces(at.cdp);
    const label = `${name} at ${width}${wide ? " in wide faces" : ""}`;
    assert.equal(await isShown(at.cdp), true, label);
    assert.deepEqual(await overPicture(at.cdp), { figures: [], words: [] }, label);
    const heights = await run(at.cdp, () => {
      const tall = () => document.documentElement.scrollHeight;
      const withIt = tall();
      document.getElementById("perch").remove();
      return [withIt, tall()];
    });
    assert.equal(heights[0], heights[1], `${label}: the picture makes the page taller`);
  }
  // Nowhere else: on a screen where the words need the room, on one attempt's own page, and where there are no runs.
  for (const [name, view] of [["history", { width: 1279, height: 900, mobile: false }], ["history", MOBILE], ["single", DESKTOP], ["empty", DESKTOP]]) {
    const at = await open(pages[name], ADDRESS[name] ?? HISTORY, view);
    assert.equal(await isShown(at.cdp), false, `${name} at ${view.width}`);
  }
  const dark = await open(pages.history, HISTORY, DESKTOP, { dark: true });
  await run(dark.cdp, () => window.scrollTo(0, document.documentElement.scrollHeight));
  await shot(dark.cdp, "closing-dark");
});

test("a run page is that attempt's own page, one step from every run", async () => {
  const { cdp, problems, logged, requests } = await open(pages.single, ADDRESS.single);
  await clean(cdp, problems, logged, requests);
  assert.equal(await exactOf(cdp, "#saved"), SINGLE.savings.realized_ms);
  assert.equal(await textOf(cdp, "saved-note"), "Saved");
  // The attempt's own page leads with its own comparison.
  assert.deepEqual([await msOf(cdp, "#cmp-full"), await msOf(cdp, "#cmp-ran"), await msOf(cdp, "#saved")], [SINGLE.comparison.without_ms, SINGLE.comparison.with_ms, SINGLE.savings.realized_ms]);
  assert.deepEqual(await run(cdp, () => ["overview", "where", "trend", "ledger", "worth"].map((id) => document.getElementById(id).hidden)), [true, true, true, true, true]);
  assert.equal(await run(cdp, () => document.getElementById("attempt").hidden), false);
  assert.equal(await textOf(cdp, "title"), `Run ${SINGLE.run.id}, attempt 1`);
  assert.equal(await run(cdp, () => document.title), `Run ${SINGLE.run.id}, attempt 1 · ${REPO} · stoop reports`);
  // The way back: the strip's first link, and the breadcrumb.
  assert.deepEqual(await run(cdp, () => [document.getElementById("back").hidden, document.getElementById("back").getAttribute("href"), document.getElementById("back").textContent]), [false, `/${REPO}`, "All runs"]);
  assert.deepEqual(await run(cdp, () => [document.getElementById("crumb-repo").getAttribute("href"), document.querySelector("#crumb-run [aria-current='page']").textContent]), [`/${REPO}`, `Run ${SINGLE.run.id} · attempt 1`]);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#section-links a")].map((a) => a.getAttribute("href"))), ["#attempt-summary", "#attempt-jobs", "#attempt-commands", "#pricing", "#method"]);
  // Where it came from, and the ways into the report from here.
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
  assert.equal(await run(cdp, () => document.querySelector(".jobsbar").getAttribute("aria-label").startsWith("Complete record:")), true);
  // Its sections are in reach of the strip, again and again, without asking for anything.
  for (let i = 0; i < 2; i += 1) {
    await press(cdp, "#section-links a[href='#attempt-jobs']");
    assert.ok(await run(cdp, () => document.querySelector("#attempt-jobs h3").getBoundingClientRect().top < 200));
    await run(cdp, () => window.scrollTo(0, 0));
  }
  await clean(cdp, problems, logged, requests);
  await shot(cdp, "run-page");
});

test("a run page on a phone keeps the way back in reach", async () => {
  const { cdp, problems, logged, requests } = await open(pages.single, ADDRESS.single, MOBILE);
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

test("an owner named like the service's own paths keeps the /github prefix in every link", async () => {
  const { cdp, problems, logged, requests } = await open(pages.reserved, RESERVED);
  await clean(cdp, problems, logged, requests);
  const own = await run(cdp, () => [...document.querySelectorAll("a[href^='/']")].map((a) => a.getAttribute("href")));
  assert.ok(own.length > 12, own.join(" "));
  for (const href of own) assert.ok(href === `/github/${RESERVED_REPO}` || href.startsWith(`/github/${RESERVED_REPO}/`), href);
  const r = SORTED[3];
  assert.equal(await run(cdp, (k) => document.querySelector(`#rows tr.run[data-key="${k}"] .c-run > a`).getAttribute("href"), keyOf(r)), `/github/${RESERVED_REPO}/runs/${r.run.id}/attempts/${r.run.attempt}`);
  assert.ok(pages.reserved.html.includes(`<a href="/github/${RESERVED_REPO}/data.json">JSON</a>`), "the no-script link names the same path");
  // Its questions go to the same path.
  const live = service(SORTED.slice(0, 12), { repo: RESERVED_REPO });
  const asking = await open(pages.reserved, RESERVED, DESKTOP, { answer: live.answer });
  await setField(asking.cdp, "#f-source", "pull_request");
  assert.equal(live.wire[0].url, `${RESERVED}/data.json?view=report&page=1&source=pull_request`);
  assert.equal(await noticeOf(asking.cdp), null);
  const one = await open(pages.reservedRun, ADDRESS.reservedRun);
  assert.equal(await run(one.cdp, () => document.getElementById("back").getAttribute("href")), `/github/${RESERVED_REPO}`);
  assert.equal(await run(one.cdp, () => document.getElementById("attempt").hidden), false);
  assert.equal(await run(one.cdp, () => document.getElementById("saved").dataset.ms), isMeasured(r) ? String(r.savings.realized_ms) : "");
  await clean(one.cdp, one.problems, one.logged, one.requests);
});

test("a private page signs out with its real origin and leaves nothing on screen", async () => {
  const posts = [];
  const state = { refuse: true };
  const answer = (request) => {
    if (request.url !== `${ORIGIN}/auth/logout`) return null;
    posts.push(request);
    return state.refuse ? plain(503, "unavailable") : { status: 303, headers: { location: "/" }, body: "" };
  };
  const { cdp, problems, logged, requests } = await open(pages.private, HISTORY, DESKTOP, { answer });
  assert.equal(await run(cdp, () => document.querySelector(".mode").textContent), "Private report");
  assert.equal(await run(cdp, () => document.getElementById("signout").hidden), false);
  // A sign-out that did not go through says so beside its button, and the report stays.
  await press(cdp, "#signout");
  await until(cdp, () => /Signing out did not work\. Try again\./.test(document.querySelector(".who").textContent));
  assert.equal(await run(cdp, () => document.querySelectorAll("#rows tr.run").length), PRIVATE.length);
  state.refuse = false;
  await press(cdp, "#signout");
  await until(cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  assert.equal(await run(cdp, () => document.querySelector("#main a").getAttribute("href")), `/auth/login?return=${encodeURIComponent(PATH)}`);
  assert.equal(await run(cdp, () => document.getElementById("sections")), null, "the strip goes with the report");
  assert.equal(await run(cdp, () => document.getElementById("stoop-data")), null, "the report's data leaves the page too");
  assert.equal(await run(cdp, () => document.querySelectorAll("img").length), 0, "and so do its pictures");
  assert.deepEqual(posts.map((p) => p.method), ["POST", "POST"]);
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
  assert.match(await textOf(old.cdp, "tally"), /Historical shadow estimate/);
  assert.equal(await exactOf(old.cdp, "#saved"), realized(ALL), "the estimate stays out of the total");
});

test("older records with no Full and Ran are left out and say so, never as zero", async () => {
  const rows = ROWS.uncompared;
  const { cdp, problems, logged, requests } = await open(pages.uncompared);
  await clean(cdp, problems, logged, requests);
  assert.equal(await run(cdp, () => document.getElementById("compare").dataset.state), "none");
  assert.equal(await textOf(cdp, "saved"), "Not measured");
  assert.equal(await textOf(cdp, "cmp-cover"), `${rows.length} older runs left out`);
  assert.equal(await run(cdp, () => document.querySelectorAll("#compare .pair").length), 0);
  assert.equal(await textOf(cdp, "cost"), "Not measured");
  assert.equal(await textOf(cdp, "cost-note"), "no Full and Ran timings in view");
  assert.equal(await run(cdp, () => document.getElementById("cost-how").hidden), true, "with no cost there is no sum to lead to");
  assert.equal(await textOf(cdp, "pricing-sum"), "Not measured: these records carry no Full and Ran timings, so there is no Saved to price.");
  assert.equal(await run(cdp, () => document.querySelector(".tally [data-metric='left-runs']").textContent), String(rows.length));
  // With no measured Saved in view, energy and carbon are not estimated, never 0.
  const s = await sumsOf(cdp);
  assert.deepEqual([s.Saved, s.Energy, s.Carbon, s["Same as driving"]], [[null, "Not measured: no Full and Ran timings in view"],
    [null, "Not estimated: no measured Saved in view"], [null, "Not estimated: no measured Saved in view"], [null, "Not estimated: no measured Saved in view"]]);
  // Each older record keeps its own figure in its details, apart from the totals.
  await press(cdp, "#rows tr.run .toggle");
  assert.match(await run(cdp, () => document.querySelector("tr.detail .old h4").textContent), /^Older measure, not counted$/);
  await shot(cdp, "history-uncompared");
});

// A run whose comparison holds only commands without both timings (the reporter emits one when none has a pair)
// has no Full and no Ran to take a difference of. Its commands are counted, but it measured nothing, and
// nothing is not zero: that is for a run whose paired commands all ran.
test("runs with no command that has both timings are not measured: the totals, the cost and the energy say so, never zero, and their commands stay counted", async () => {
  const rows = ROWS.noneMeasured;
  assert.ok(rows.length === 2 && rows.every((r) => r.comparison.matched === 0 && r.comparison.unmatched === 3 && r.comparison.without_ms === 0 && r.savings.realized_ms === 0 && r.cost.usd_micros === 0));
  const { cdp, problems, logged, requests } = await open(pages.noneMeasured);
  await clean(cdp, problems, logged, requests);
  // The headline has no figure, bars or meter, says why, and still counts every command that could not be paired.
  assert.deepEqual(await headlineOf(cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in view has both timings", cover: "0 of 6 commands paired",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Ran timings in view",
  });
  const scope = await scopeOf(cdp);
  assert.ok(scope.endsWith(" 6 commands without both timings are left out of the totals."), scope);
  assert.doesNotMatch(scope, /the rest of each run|Gross:/);
  // The breakdown and the energy say the same, and the energy still names what was left out beside it.
  const tally = await tallyLines(cdp);
  assert.deepEqual([tally.Saved, tally["Estimated cost saved"]], [["Not measured", "no Full and Ran timings in view"], ["Not measured", "no Full and Ran timings in view"]]);
  assert.deepEqual(Object.keys(tally).filter((k) => ["Full", "Ran", "Older runs", "Saved, not priced", "Jobs not launched", "Commands stooped"].includes(k)), []);
  assert.equal(tally["Evidence gaps"][1], "6 untimed commands, 0 unverified and 0 conflicting receipts; only that work is left out");
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [null, "Not measured: no Full and Ran timings in view; left out: 6 untimed commands"],
    Energy: [null, "Not estimated: no measured Saved in view"],
    Carbon: [null, "Not estimated: no measured Saved in view"],
    "Same as driving": [null, "Not estimated: no measured Saved in view"],
  });
  // Nothing above the runs reads as a measured zero.
  assert.doesNotMatch(await run(cdp, () => ["top", "worth"].map((id) => document.getElementById(id).textContent).join(" ")), /\b0 s\b|\$0\.00(?!\d)|\b0\s*h\b|\b0\s*kWh\b|\b0\s*g\s*CO2e/);
  // Nor do the breakdowns or the daily chart: every line and every day says it is not measured, and the chart says
  // why it has no Saved to draw, while the attempts behind each line and day stay counted.
  assert.equal(await textOf(cdp, "where-note"), "Not measured: no command in view has both timings, so no line has a Saved. Select a name to show only its runs.");
  for (const [id, name] of [["by-source", "Branches"], ["by-workflow", "CI"], ["by-branch", "main"]]) {
    assert.deepEqual(await splitOf(cdp, id), [[name, "2", "Not measured6 untimed, left out"]], id);
  }
  assert.equal(await run(cdp, () => document.querySelector("#plot-days .empty-plot")?.textContent), "Not measured: no command in view has both timings.");
  assert.equal(await run(cdp, () => document.querySelectorAll("#plot-days svg").length), 0, "no chart of zero");
  assert.equal(await textOf(cdp, "readout-days"), "");
  assert.deepEqual(await daysOf(cdp), [["1 Dec 2026", "1", "Not measured", "Not measured"], ["2 Dec 2026", "1", "Not measured", "Not measured"]]);
  assert.equal(await textOf(cdp, "readout-runs"),
    "The 2 runs on this page, left to right as listed: jobs above, Saved below. Job outcomes were not recorded for these runs. None is measured, so each has a hollow mark below. Select a column to open its row.");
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
  const one = await open(pages.unmeasuredRun, ADDRESS.unmeasuredRun);
  await clean(one.cdp, one.problems, one.logged, one.requests);
  assert.deepEqual(await headlineOf(one.cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in this attempt has both timings", cover: "0 of 3 commands paired",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Ran timings in view",
  });
  const own = await factsOf(one.cdp);
  assert.deepEqual([own.Saved, own["Estimated cost saved"]], [[["Total saved", "Not measured"]], [["Total", "Not measured"]]]);
  // Older records beside them are counted as left out, apart from the commands that could not be paired.
  const older = await open(pages.noneMeasuredOlder);
  await clean(older.cdp, older.problems, older.logged, older.requests);
  assert.deepEqual(await run(older.cdp, () => [document.getElementById("saved").textContent, document.getElementById("saved-note").textContent, document.getElementById("cmp-cover").textContent]),
    ["Not measured", "no command in view has both timings", "0 of 6 commands paired; 2 older runs left out"]);
  assert.equal((await sumsOf(older.cdp)).Saved[1], "Not measured: no Full and Ran timings in view; left out: 2 older runs, 6 untimed commands");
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
  assert.equal(await textOf(alone.cdp, "pricing-sum"), "Every paired command ran, so there is no saving to price.");
  assert.deepEqual(await sumsOf(alone.cdp), {
    Saved: [`0${NB}h`, "0 s across 1 measured run in view"],
    Energy: [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"],
    Carbon: [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"],
    "Same as driving": [`0${NB}miles`, `0 g ${TAILPIPE}`],
  });
  assert.equal(await run(alone.cdp, () => document.querySelectorAll("#plot-runs .m-old").length), 0, "a measured zero draws no hollow mark");
  assert.deepEqual(await rowOf(alone.cdp, keyOf(zero)), { pair: "Full 5.0 s, Ran 5.0 s", cost: "Est. cost $0.00", saved: "0 s", figure: true, note: null });
  await press(alone.cdp, `#rows tr.run[data-key="${keyOf(zero)}"] .toggle`);
  const facts = await factsOf(alone.cdp);
  assert.deepEqual([facts.Saved.at(-1), facts["Estimated cost saved"][0]], [["Total saved", "0 s"], ["Total", "$0.00"]]);
  // Beside a run with no paired command the zero is still 0 s, and that run is the one that is not measured.
  const beside = await openLive("zeroBeside");
  await clean(beside.cdp, beside.problems, beside.logged, beside.requests);
  const head = await headlineOf(beside.cdp);
  assert.deepEqual([head.state, head.saved, head.word, head.ms, head.note, head.cover, head.meter], ["paired", "0 s", false, "0", "Saved, gross", "1 of 4 commands paired", true]);
  assert.deepEqual([head.cost, head.costNote], ["Not measured", "no measured saving to price"], "no saving to price, and commands left out, is not a price of $0.00");
  assert.equal(await textOf(beside.cdp, "pricing-sum"), "No measured saving to price. 3 commands without both timings are left out.");
  assert.deepEqual(await sumsOf(beside.cdp), {
    Saved: [`0${NB}h`, "0 s across 1 measured run in view; left out: 3 untimed commands"],
    Energy: [`0${NB}kWh`, "0 h × 5.4 W ÷ 1,000"],
    Carbon: [`0${NB}g${NB}CO2e`, "0 kWh × 460 g CO2e/kWh"],
    "Same as driving": [`0${NB}miles`, `0 g ${TAILPIPE}`],
  });
  assert.deepEqual(await rowOf(beside.cdp, keyOf(zero)), { pair: "Full 5.0 s, Ran 5.0 s", cost: "Est. cost $0.00", saved: "0 s", figure: true, note: null });
  assert.deepEqual(await rowOf(beside.cdp, keyOf(MIX.unpaired[0])), { pair: "Not paired", cost: "Est. cost Not measured", saved: "Not measured", figure: false, note: "3 untimed, left out" });
  assert.equal(await run(beside.cdp, () => document.querySelectorAll("#plot-runs .m-old").length), 1, "a hollow mark for the run that is not measured only");
  // Sorted by Saved, the measured zero is above the run that is not measured.
  await press(beside.cdp, "#runs .sort[data-sort='saved']");
  await answered(beside.cdp);
  assert.deepEqual(await keysShown(beside.cdp), [keyOf(zero), keyOf(MIX.unpaired[0])]);
  await shot(beside.cdp, "history-zero-beside-unmeasured");
});

test("a comparison with nothing counted in it measures nothing either, and is never a price of $0.00", async () => {
  const [r] = ROWS.emptyComparison;
  assert.deepEqual(r.comparison, { without_ms: 0, with_ms: 0, matched: 0, unmatched: 0 });
  assert.equal(r.savings.unknown, 0, "no untimed command to make it not measured: the comparison alone says so");
  const { cdp, problems, logged, requests } = await open(pages.emptyComparison);
  await clean(cdp, problems, logged, requests);
  assert.deepEqual(await headlineOf(cdp), {
    state: "none", saved: "Not measured", word: true, ms: "", note: "no command in view has both timings", cover: "",
    meter: false, bars: 0, cost: "Not measured", costNote: "no Full and Ran timings in view",
  });
  assert.deepEqual(await rowOf(cdp, keyOf(r)), { pair: "Not paired", cost: "Est. cost Not measured", saved: "Not measured", figure: false, note: null });
  // The line for its workflow in the breakdown says the same, and so does the energy.
  assert.equal(await run(cdp, () => document.querySelector("#by-workflow .c-cost").textContent), "Not measured");
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [null, "Not measured: no Full and Ran timings in view"],
    Energy: [null, "Not estimated: no measured Saved in view"],
    Carbon: [null, "Not estimated: no measured Saved in view"],
    "Same as driving": [null, "Not estimated: no measured Saved in view"],
  });
});

test("runs with no paired command beside measured ones add their commands to the pairing line, and nothing to the figures or the count of measured runs", async () => {
  const rows = ROWS.windowMixed;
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
  assert.equal(await textOf(tiny.cdp, "cost"), "<$0.0001");
  assert.equal(await run(tiny.cdp, () => document.querySelector("#rows tr.run .c-cost .num").textContent), "<$0.0001");
  // So are its energy and carbon: positive, below the smallest figure shown, and never 0.
  const s = await sumsOf(tiny.cdp);
  assert.deepEqual([s.Saved, s.Energy[0], s.Carbon[0]], [[`0.0000833${NB}h`, "300 ms across 1 measured run in view"], `<0.0001${NB}kWh`, `<0.01${NB}g${NB}CO2e`]);
  assert.equal(s.Energy[1], "0.0000833 h × 5.4 W ÷ 1,000");
  assert.deepEqual(s["Same as driving"], [`<0.01${NB}miles`, `0.000207 g ${TAILPIPE}`]);
  const free = await open(pages.free);
  await clean(free.cdp, free.problems, free.logged, free.requests);
  assert.equal(await textOf(free.cdp, "cost"), "$0.00");
  assert.equal(await textOf(free.cdp, "cost-note"), "rounds to $0, a free rate or under a millionth");
  // The rate sheet says which runners are free; nothing says this estimate is.
  assert.doesNotMatch(await run(free.cdp, () => [...document.getElementById("main").children].filter((x) => !["pricing", "method"].includes(x.id)).map((x) => x.innerText).join(" ")), /free GitHub|nothing saved/i);
});

test("commands without both timings stay flagged as evidence gaps, never as a price problem or a whole run left out", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("untimed");
  await clean(cdp, problems, logged, requests);
  const n = UNTIMED.length;
  const untimed = untimedOf(UNTIMED);
  assert.ok(UNTIMED.every((r) => r.comparison && r.cost.unpriced_ms === 0 && r.savings.unknown > 0 && r.totals.partial > 0));
  // Every run is still flagged, and named only for what is wrong with it.
  assert.equal(await textOf(cdp, "attention"), String(n));
  assert.equal(await textOf(cdp, "attention-note"), `of ${n} runs: evidence gaps`);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#attention-list li")].map((li) => li.textContent)), [`${n} runs with evidence gaps`]);
  // Every saved minute has a rate, so nothing above the strip mentions a price, and the statement says so.
  assert.equal(await textOf(cdp, "cost-note"), "an estimate at published rates, not a bill");
  assert.doesNotMatch(await run(cdp, () => document.getElementById("top").innerText), /pric/i);
  const tally = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("#tally > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector(".why").textContent])));
  assert.equal(tally["Saved, not priced"], "every saved minute has a rate");
  assert.equal(tally["Evidence gaps"], `${untimed} untimed commands, 0 unverified and 0 conflicting receipts; only that work is left out`);
  // Commands, whatever became of them, and only their own time is left out.
  assert.match(await scopeOf(cdp), new RegExp(` ${untimed} commands without both timings are left out of the totals; the rest of each run still counts\\.$`));
  // Each run keeps its Saved and its price; its untimed commands and its partly read job stay two gaps.
  for (const r of UNTIMED) {
    const row = await run(cdp, (k) => {
      const tr = document.querySelector(`#rows tr.run[data-key="${k}"]`);
      return { saved: Number(tr.querySelector(".c-saved .num").title.split(" ms")[0].replace(/,/g, "")), note: tr.querySelector(".gapnote").textContent, gaps: tr.querySelector(".c-gaps").textContent, cost: tr.querySelector(".c-cost .num")?.textContent ?? "" };
    }, keyOf(r));
    assert.deepEqual([row.saved, row.note, row.gaps], [r.savings.realized_ms, `${r.savings.unknown} untimed, left out`, `${r.savings.unknown} untimed · 1 of ${r.totals.jobs} jobs not fully read`]);
    assert.match(row.cost, /^\$0\.0[0-9]+$/);
  }
  // 20 minutes of measured Saved: 1/3 h × 5.4 W is 1.8 Wh, 0.0018 kWh × 460 g per kWh is 0.828 g, and that is about 11
  // feet at 400 g a mile, so under the smallest drive the page names.
  assert.deepEqual(await sumsOf(cdp), {
    Saved: [`0.3333${NB}h`, `20 m across ${n} measured runs in view; left out: ${untimed} untimed commands`],
    Energy: [`about${NB}0.0018${NB}kWh`, "0.3333 h × 5.4 W ÷ 1,000"],
    Carbon: [`about${NB}0.83${NB}g${NB}CO2e`, "0.0018 kWh × 460 g CO2e/kWh"],
    "Same as driving": [`<0.01${NB}miles`, `0.828 g ${TAILPIPE}`],
  });
  const said = await run(cdp, () => `${document.getElementById("main").textContent} ${[...document.querySelectorAll("[title]")].map((x) => x.title).join(" ")}`);
  assert.doesNotMatch(said, /skips? or omissions?|untimed skips?|skips? untimed|untimed stooped/i);
  // The evidence filter finds every one of them, and the price filter none.
  await setField(cdp, "#f-gaps", true);
  assert.deepEqual(await keysShown(cdp), UNTIMED.slice().sort(newest).map(keyOf));
  await setField(cdp, "#f-gaps", false);
  await setField(cdp, "#f-unpriced", true);
  assert.deepEqual(await keysShown(cdp), []);
  await setField(cdp, "#f-unpriced", false);
  assert.deepEqual(live.asked(), ["page=1&gaps=1", "page=1", "page=1&unpriced=1", "page=1"]);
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
  assert.equal(await scopeOf(cdp), "No run attempts have been published for this repository in the last 90 days.");
  assert.deepEqual(await run(cdp, () => ["figure", "compare", "tiles", "filters", "statement", "overview", "where", "trend", "worth", "pricing", "ledger", "attempt", "sections", "window", "reading"].map((id) => [id, document.getElementById(id).hidden]).filter(([, hidden]) => !hidden)), []);
  assert.equal(await run(cdp, () => document.getElementById("nothing").hidden), false);
  assert.equal(await run(cdp, () => document.querySelector("#nothing a").getAttribute("href")), "https://stoop.build/docs/ci.html#ci-report-action");
  await shot(cdp, "empty");
});

// Everything is inside the screen, at a size a reader can read and press, and no box cuts its words off.
async function readable(cdp, view, label) {
  const o = await overflow(cdp);
  assert.ok(o.page <= o.vw, `${label}: the page scrolls sideways: ${o.page} > ${o.vw}; past the edge: ${o.out.join("; ") || "nothing outside the boxes that scroll on purpose"}`);
  assert.deepEqual(o.out, [], `${label}: elements leave the screen`);
  const m = await run(cdp, () => {
    const px = (el) => parseFloat(getComputedStyle(el).fontSize);
    const small = [...document.querySelectorAll("main *, header *")].filter((el) => el.childElementCount === 0 && el.textContent.trim() && el.getClientRects().length && !el.closest("svg, .vh, thead, .skip")).map((el) => [px(el), el.className, el.textContent.slice(0, 20)]).filter(([size]) => size < 12);
    const controls = [...document.querySelectorAll("button, select, input:not([type=checkbox]), .pager a")].filter((el) => el.getClientRects().length && !el.closest("thead"));
    const clipped = [...document.querySelectorAll("h1, .big, .amt, .res, .toggle, .lede, .scope, .covers, .window p, .why, .pager, .jobs-key dt, .ledger-note, .calc")].filter((el) => el.getClientRects().length && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).display !== "inline").map((el) => el.className || el.tagName);
    const listed = document.querySelector("#rows tr.run");
    return {
      body: px(document.body), small, clipped,
      short: controls.map((el) => [el.id || el.className, Math.round(el.getBoundingClientRect().height)]).filter(([, hgt]) => hgt < 40),
      grid: listed && getComputedStyle(listed).display,
      charts: [...document.querySelectorAll("#trend .chart")].map((c) => Math.round(c.getBoundingClientRect().top)),
    };
  });
  assert.ok(m.body >= 16, `${label}: body text is ${m.body}px`);
  assert.deepEqual(m.small, [], `${label}: text below 12px`);
  assert.deepEqual(m.clipped, [], `${label}: text cut off by its box`);
  if (view.mobile) {
    assert.deepEqual(m.short, [], `${label}: controls shorter than 40px`);
    if (m.grid !== null) assert.equal(m.grid, "grid", `${label}: runs set as statement lines`);
  } else if (view === DESKTOP) {
    assert.equal(m.charts[0], m.charts[1], `${label}: the two charts sit side by side`);
  }
}
for (const [name, view, dark, wide] of [
  ["desktop", DESKTOP, false], ["desktop-dark", DESKTOP, true], ["mobile", MOBILE, false], ["mobile-dark", MOBILE, true], ["small", SMALL, false],
  ["small-wide-faces", SMALL, false, true], ["mobile-wide-faces", MOBILE, true, true],
]) {
  test(`the ${name} layout keeps everything inside the screen and readable`, async () => {
    const { cdp, live, problems, logged, requests } = await openLive("history", { view, dark });
    if (wide) await wideFaces(cdp);
    // A run with every kind of detail, opened, on the second page, so the pages, the filters and the details are all drawn.
    await setField(cdp, "#f-query", String(ALL[100].run.id));
    await press(cdp, `#rows tr.run[data-key="${keyOf(ALL[100])}"] .toggle`);
    await readable(cdp, view, "a run opened");
    await setField(cdp, "#f-query", "");
    await go(cdp, "next");
    // Its two steps are where a thumb reaches them on a phone, with the place between them, and every page elsewhere.
    assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#pager .page-of, #pager ol")].map((n) => n.getClientRects().length > 0)), view.mobile ? [false, true] : [true, false]);
    await readable(cdp, view, "the second page");
    await clean(cdp, problems, logged, requests, live.allowed);
    await run(cdp, () => window.scrollTo(0, 0));
    await shot(cdp, `history-${name}`);
    await shotOf(cdp, `worth-close-${name}`, "#worth");
    await shotOf(cdp, `cost-close-${name}`, "#pricing");
    await shotOf(cdp, `runs-close-${name}`, "#ledger");
  });
}

// Between a phone and a full page. The run list has more columns than such a screen has room for, and how many fit
// depends on the runs and on the faces, so nothing here names the width where it changes: it is a table exactly where a
// table fits, and everywhere else each run is set on two lines under the same headings.
const resize = async (cdp, width) => {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  // The list is fitted in the frame after the one that has the new width.
  await settle(cdp);
  await settle(cdp);
};
const listOf = (cdp) => run(cdp, () => {
  const runs = document.getElementById("runs");
  const vw = document.documentElement.clientWidth;
  const shown = (row) => [...row.cells].filter((c) => !c.hidden).map((c) => {
    const words = [];
    const walk = document.createTreeWalker(c, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const at = walk.currentNode.parentElement;
      if (!walk.currentNode.textContent.trim() || at.closest(".vh, .m-label")) continue;
      const r = document.createRange();
      r.selectNodeContents(walk.currentNode);
      words.push(...[...r.getClientRects()].filter((b) => b.width > 1).map((b) => ({ said: `${c.className.split(" ")[0]} "${walk.currentNode.textContent.trim().slice(0, 20)}"`, left: b.left, right: b.right, top: b.top, bottom: b.bottom })));
    }
    return { key: c.className.split(" ")[0], box: c.getBoundingClientRect(), words };
  });
  const head = shown(runs.tHead.rows[0]);
  const rows = [head, ...[...runs.querySelectorAll("#rows > tr.run")].map(shown)];
  const faults = new Set();
  for (const cells of rows) for (const c of cells) {
    const over = head.find((h) => h.key === c.key).box;
    if (Math.abs(over.left - c.box.left) > 1 || Math.abs(over.right - c.box.right) > 1) faults.add(`${c.key} is not under its heading`);
    for (const w of c.words) {
      if (w.left < -0.5 || w.right > vw + 0.5) faults.add(`${w.said} is off the screen`);
      if (w.left < c.box.left - 1 || w.right > c.box.right + 1) faults.add(`${w.said} leaves its column`);
      for (const d of cells) if (d !== c) for (const x of d.words) {
        if (w.left < x.right - 0.5 && x.left < w.right - 0.5 && w.top < x.bottom - 0.5 && x.top < w.bottom - 0.5) faults.add(`${w.said} meets ${x.said}`);
      }
    }
  }
  const lines = getComputedStyle(runs.querySelector("#rows > tr.run")).display === "grid";
  // What the table would take, measured the way the page measures it and put back at once.
  const was = runs.className;
  runs.classList.remove("tiers");
  const fits = runs.getBoundingClientRect().right <= vw + 0.5;
  runs.className = was;
  return { lines, fits, headings: head.length, faults: [...faults].slice(0, 6) };
});
test("between a phone and a full page every part of a run stays on the screen under its heading, and nothing runs off the side", async () => {
  const widths = [1280, 1260, 1024, 900, 820, 768, 761, 760];
  // Every column there can be, in the page's faces and in wider ones; long names; and runs with a note under each figure.
  // The first goes down through the widths and back up, as a reader drags a window, so each is reached from either side.
  for (const [name, wide, steps] of [["history", false, [...widths, ...widths.toReversed()]], ["history", true, widths], ["longNames", true, widths], ["untimed", false, widths]]) {
    const { cdp, problems, logged, requests } = await open(pages[name], HISTORY, { width: 1280, height: 900, mobile: false });
    if (wide) await wideFaces(cdp);
    for (const width of steps) {
      await resize(cdp, width);
      const label = `${name} at ${width}${wide ? " in wide faces" : ""}`;
      const o = await overflow(cdp);
      assert.ok(o.page <= o.vw, `${label}: the page scrolls sideways: ${o.page} > ${o.vw}; past the edge: ${o.out.join("; ")}`);
      assert.deepEqual(o.out, [], `${label}: elements leave the screen`);
      if (width <= 760) {
        // The phone's own statement, whose headings are only for a screen reader.
        assert.deepEqual(await run(cdp, () => [getComputedStyle(document.querySelector("#rows > tr.run")).display, getComputedStyle(document.querySelector("#runs thead")).position]), ["grid", "absolute"], label);
        continue;
      }
      const list = await listOf(cdp);
      assert.deepEqual(list.faults, [], label);
      assert.equal(list.headings, name === "history" ? 9 : 8, `${label}: every column keeps its heading`);
      assert.equal(list.lines, !list.fits, `${label}: a table ${list.fits ? "fits" : "does not fit"}, and the list is ${list.lines ? "on two lines" : "a table"}`);
      if (width <= 900) assert.equal(list.lines, true, `${label}: no table of a run fits here`);
    }
    await clean(cdp, problems, logged, requests);
  }
  // A full page keeps its table, whatever the faces.
  for (const wide of [false, true]) {
    const { cdp } = await open(pages.history, HISTORY, DESKTOP);
    if (wide) await wideFaces(cdp);
    assert.equal((await listOf(cdp)).lines, false, "a table on a full page");
  }
  // The headings still put the list in order, the pages still turn, and a run still opens, across the whole width.
  const { cdp, live, problems, logged, requests } = await openLive("history", { view: { width: 900, height: 900, mobile: false } });
  await press(cdp, "#runs .sort[data-sort='saved']");
  await answered(cdp);
  assert.deepEqual(live.asked(), ["page=1&sort=saved"]);
  assert.equal(await run(cdp, () => document.querySelector("#runs th.c-saved").getAttribute("aria-sort")), "descending");
  await go(cdp, "next");
  assert.deepEqual(live.asked(), ["page=1&sort=saved", "page=2&sort=saved"]);
  await setField(cdp, "#f-query", String(ALL[100].run.id));
  await press(cdp, `#rows tr.run[data-key="${keyOf(ALL[100])}"] .toggle`);
  const opened = await run(cdp, () => {
    const box = document.getElementById("ledger-list").getBoundingClientRect();
    const panel = document.querySelector("#rows tr.detail > td").getBoundingClientRect();
    return [Math.round(panel.left - box.left), Math.round(panel.right - box.right), document.querySelectorAll("#rows tr.detail .cmd-table").length];
  });
  assert.deepEqual(opened, [0, 0, 1], "the opened run has the whole width of the list");
  const after = await listOf(cdp);
  assert.deepEqual([after.lines, after.faults], [true, []]);
  const o = await overflow(cdp);
  assert.deepEqual([o.page, o.out], [o.vw, []], "an opened run pushes nothing off the screen");
  await clean(cdp, problems, logged, requests, live.allowed);
  await shotOf(cdp, "runs-close-tablet", "#ledger");
});

test("long report durations use compact mixed units without changing their measured milliseconds", async () => {
  const { cdp } = await open(pages.longTime);
  assert.equal(await textOf(cdp, "saved"), "5w, 3d, 22h, 40m");
  assert.equal(await run(cdp, () => document.getElementById("saved").title), "3,364,800,000 ms: Full minus Ran");
});

// ---------- the README badge
// The badge's value as the page draws it: the same steps and the same numbers, with the page's spacing and digit
// grouping. What the badge says after it, "saved, 30d", the page says on the line under the figure.
function pageFigure(value) {
  const v = value.replace(/, 30d$/, "");
  if (v === "no net saving") return ["No net saving", "in the last 30 UTC days"];
  if (v === "under 1m saved") return ["Under 1 minute", "saved, net, in the last 30 UTC days"];
  const parts = [...v.replace(/ saved$/, "").matchAll(/([0-9,]+)\s*([ywdhm])/g)];
  assert.ok(parts.length, `the badge drew ${value}`);
  return [parts.map((m) => `${fmtN(Number(m[1].replaceAll(",", "")))}${m[2]}`).join(", "), "saved, net, in the last 30 UTC days"];
}

test("the first figure is the README badge's own, in the badge's own steps", async () => {
  // Every case the badge's own tests draw, read back from the golden SVG: the page says the same figure, and not the
  // one a run here published.
  assert.ok(BADGE_CASES.length >= 9 && BADGE_CASES.some((c) => c.ms === 0) && BADGE_CASES.some((c) => c.ms < 0), "the badge's cases include zero and below");
  for (const c of BADGE_CASES) {
    const { cdp, problems } = await open(pages[`badge-${c.name}`]);
    const b = await badgeOf(cdp);
    assert.deepEqual([b.state, b.figure, b.of], ["current", ...pageFigure(c.value)], `${c.name}: the badge drew ${c.value}`);
    assert.deepEqual([b.ms, b.title], [String(c.ms), `${fmtN(c.ms)} ms`], c.name);
    assert.deepEqual(problems, [], c.name);
    await chrome.closePages();
  }
  // The steps at their edges and at the ends of the safe range: rounded down to whole minutes, never up.
  for (const [ms, figure] of Object.entries(READING_EDGES)) {
    const { cdp, problems } = await open(pages[`reading${ms}`]);
    const b = await badgeOf(cdp);
    assert.deepEqual([b.figure, b.of, b.ms, b.title], [figure, `${Number(ms) > 0 ? "saved, net, " : ""}in the last 30 UTC days`, ms, `${fmtN(Number(ms))} ms`], ms);
    if (ms === "3364800000") assert.deepEqual(await run(cdp, () => {
      const figure = document.getElementById("reading-saved");
      return [figure.textContent, [...figure.querySelectorAll("i")].map((unit) => [unit.textContent, unit.closest("[aria-hidden]")?.getAttribute("aria-hidden") ?? null])];
    }), ["5w, 3d, 22h, 40m", [["w", null], ["d", null], ["h", null], ["m", null]]]);
    assert.deepEqual(problems, [], ms);
    await chrome.closePages();
  }
  // No reported job has no figure at all, never a zero, in the badge's own words.
  assert.equal(drawnBy("ci-no-reports"), "no reports yet");
  assert.equal((await badgeOf((await open(pages.liveNone)).cdp)).figure.toLowerCase(), drawnBy("ci-no-reports"));
});

test("a current figure, no reports, a figure that could not be read and an older service are never taken for each other", async () => {
  const none = { state: "none", plate: ["README badge", "Read as this page opened"], figure: "No reports yet", ms: null, title: null, of: null,
    why: "Stoop Metrics has no CI job to count for this repository in the last 30 UTC days. The README badge says the same." };
  // The newest reading published is on a run the second page lists. It is drawn under its date and as no more than that.
  const dated = { state: "dated", figure: "2h, 5m", ms: "7559999", title: "7,559,999 ms", of: "saved, net, in the 30 UTC days to 20 Dec 2026" };
  const newest = `This is the newest reading a CI report here published, across 412 CI jobs that reported to Stoop Metrics, ${WHOLE} The README badge may show another figure.`;
  const lost = { ...dated, plate: ["README badge", "Not current, read on 20 Dec 2026, 11:50 UTC"], why: `The current figure could not be read as this page opened. ${newest}` };
  const missing = { state: "missing", plate: ["README badge", "Not read as this page opened"], figure: "Not available", ms: null, title: null, of: null,
    why: "The current figure could not be read as this page opened, and no CI report kept here carries an earlier one. The figures below do not depend on it." };
  const inks = {};
  for (const [name, want] of Object.entries({ live: CURRENT_DRAWN, private: CURRENT_DRAWN, livePlaced: CURRENT_DRAWN, liveNone: none, lost, missing, readingDeep: { ...dated, plate: ["README badge", "Read on 20 Dec 2026, 11:50 UTC"], why: newest } })) {
    const { cdp, problems, logged, requests } = await open(pages[name], ADDRESS[name] ?? HISTORY);
    await clean(cdp, problems, logged, requests);
    assert.deepEqual(await badgeOf(cdp), want, name);
    // Only a current figure is called current, wherever a reader looks, and only the line under a 30 day figure of its
    // own says the last 30 days. The window line below says of itself that it is gross.
    const block = await textOf(cdp, "reading");
    assert.equal(/Current as of\b/.test(block), want.state === "current", name);
    if (want.state === "dated") assert.doesNotMatch(block, /last 30/, name);
    // It names no run and leads nowhere: there is nothing in it to press.
    assert.equal(await run(cdp, () => document.querySelectorAll("#reading a, #reading button, #reading [tabindex]").length), 0, name);
    // What the page says once at the top it does not say again beside the 30 day line.
    assert.equal(await run(cdp, () => document.getElementById("badge-note")), null, name);
    inks[name] = await run(cdp, () => {
      const plate = getComputedStyle(document.querySelector(".plaque"), "::before");
      return { size: parseFloat(getComputedStyle(document.querySelector(".read-fig")).fontSize), plate: plate.backgroundColor, seam: plate.borderRightColor };
    });
    await shotOf(cdp, `badge-${name}`, "#top");
  }
  // A figure that is not current looks it: half the size or less, on a grey plate with no yellow seam.
  for (const name of ["lost", "readingDeep", "missing"]) {
    assert.ok(inks[name].size <= inks.live.size * 0.6, `${name}: ${inks[name].size}px beside ${inks.live.size}px`);
    assert.notEqual(inks[name].plate, inks.live.plate, name);
    assert.notEqual(inks[name].seam, inks.live.seam, name);
  }
  assert.equal(inks.live.seam, "rgb(240, 196, 25)", "the badge's own yellow");
  assert.deepEqual([inks.liveNone.plate, inks.liveNone.seam], [inks.live.plate, inks.live.seam], "that nothing has reported is a current answer");
  // An older service with no reading says nothing of the badge at the top, and what the badge measures by the 30 day line.
  const older = await open(pages.history);
  assert.equal(await badgeOf(older.cdp), null);
  assert.equal((await windowLines(older.cdp)).at(-1), BADGE);
  // Three published readings: the newest is shown alone, never added to the others, whatever run carries it.
  const three = await badgeOf((await open(pages.readingNewest)).cdp);
  assert.deepEqual([three.plate[1], three.figure, three.ms], ["Read on 20 Dec 2026, 11:00 UTC", "2h, 5m", "7559999"]);
  // Nothing published yet: the badge can still have a figure, and there are no filters or figures below it to speak of.
  for (const [name, figure] of [["liveEmpty", "1d, 21h, 12m"], ["noneEmpty", "No reports yet"], ["missingEmpty", "Not available"]]) {
    const { cdp, problems, logged, requests } = await open(pages[name]);
    await clean(cdp, problems, logged, requests);
    const b = await badgeOf(cdp);
    assert.equal(b.figure, figure, name);
    assert.doesNotMatch(b.why, /below/, name);
    assert.deepEqual(await run(cdp, () => ["nothing", "compare", "tiles", "filters"].map((id) => document.getElementById(id).hidden)), [false, true, true, true], name);
  }
  // A run's own page keeps to the run, whatever its attempt carries.
  const own = await open(pages.readingRun, ADDRESS.readingRun);
  assert.equal(await badgeOf(own.cdp), null);
  assert.doesNotMatch(await wordsOf(own.cdp), NET);
});

test("the badge's figure stays as the page opened with it, whatever is filtered, sorted or paged, and asks for nothing", async () => {
  // Every answer to a question carries the newest reading a run published, as an older service's page would show it.
  for (const [name, want] of [["live", CURRENT_DRAWN], ["liveNone", null], ["lost", null], ["missing", null]]) {
    const { cdp, live, problems, logged, requests } = await openLive(name);
    const drawn = await badgeOf(cdp);
    if (want) assert.deepEqual(drawn, want);
    assert.equal(live.wire.length, 0, `${name}: nothing is asked for on opening`);
    // The answers do carry another figure, so a page that drew what they carry would show it.
    if (name !== "missing") assert.deepEqual(live.view({ source: "branch" }).summary.badge_snapshot, reading(NOW_S - 600, 7559999, 412));
    // The same words, in the very nodes the page opened with: nothing here is drawn a second time.
    await run(cdp, () => { window.__badge = [...document.querySelectorAll("#reading, #reading *")]; });
    const steady = async (what) => {
      assert.deepEqual(await badgeOf(cdp), drawn, `${name}: ${what}`);
      assert.equal(await run(cdp, () => window.__badge.every((n) => n.isConnected)), true, `${name}: ${what} drew it again`);
    };
    await setField(cdp, "#f-source", "branch");
    await steady("a filter");
    await setField(cdp, "#f-source", "merge_queue");
    assert.match(await scopeOf(cdp), /^No run attempt matches the filters\./);
    await steady("a filter nothing matches");
    await press(cdp, "#f-clear");
    await answered(cdp);
    await steady("no filter");
    await press(cdp, "#runs .sort[data-sort='saved']");
    await answered(cdp);
    await steady("another order");
    if (name !== "missing") {
      await go(cdp, "next");
      await steady("another page");
    }
    await run(cdp, () => history.back());
    await quiet(200);
    await answered(cdp);
    await steady("going back");
    assert.ok(live.wire.length >= 5 && live.wire.every((w) => w.url.startsWith(`${HISTORY}/data.json?view=report&`)), `${name}: only the runs were asked for: ${live.asked()}`);
    await clean(cdp, problems, logged, requests, live.allowed);
  }
  // A page of runs redraws the runs and nothing over them: the figure that came apart from the totals is not a change.
  const { cdp } = await openLive("live");
  await run(cdp, () => { window.__drawn = [...document.querySelectorAll("#top *, #overview *, #worth *")].filter((n) => n.localName !== "option"); });
  await go(cdp, "next");
  assert.equal(await run(cdp, () => window.__drawn.every((n) => n.isConnected)), true, "nothing over the runs was drawn again");
  // While a filter's answer is on its way the figures it will change step back, and this one, which it will not, stays.
  const held = await openLive("live", { url: `${HISTORY}#ledger?source=branch`, hold: true });
  await quiet(400);
  assert.deepEqual(await run(held.cdp, () => [".lead", ".scoped", "#reading"].map((s) => getComputedStyle(document.querySelector(s)).opacity)), ["0.5", "0.5", "1"]);
  await run(held.cdp, () => window.__release());
  await answered(held.cdp);
  // The gross figures beside it are the same as with no badge at all, and stay gross.
  const plainPage = await open(pages.readingDeep);
  const beside = await open(pages.live);
  for (const id of ["compare", "tiles", "scope", "window", "tally", "sums"]) assert.equal(await textOf(beside.cdp, id), await textOf(plainPage.cdp, id), id);
  assert.match(await textOf(beside.cdp, "compare-scope"), /^Gross, for all 25 kept run attempts, from [0-9]+ Dec to [0-9]+ Dec 2026$/);
  assert.match((await windowLines(beside.cdp))[0], / saved, gross, /);
  assert.equal(await textOf(beside.cdp, "saved-note"), "Saved, gross");
});

test("signing out takes the badge's figure with the report", async () => {
  const { cdp } = await open(pages.private, HISTORY, DESKTOP, { answer: (r) => (r.url === `${ORIGIN}/auth/logout` ? { status: 303, headers: { location: "/" }, body: "" } : null) });
  assert.deepEqual(await badgeOf(cdp), CURRENT_DRAWN);
  await press(cdp, "#signout");
  await until(cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  assert.doesNotMatch(await wordsOf(cdp), /45 h|162,?779|README badge/);
});

test("the badge's figure leads the page: first, largest, clear of the falcon, and never cut off", async () => {
  // A figure as long as the badge can draw, and the longest reasons, on every kind of screen, in the page's faces and in
  // wider ones.
  const long = `reading${Number.MAX_SAFE_INTEGER}`;
  const full = [];
  for (const [name, view, wide, dark] of [
    ["live", DESKTOP], ["live", DESKTOP, true, true], ["live", { width: 1920, height: 1080, mobile: false }], ["live", { width: 2560, height: 1440, mobile: false }], ["live", { width: 1001, height: 900, mobile: false }, true], ["live", { width: 1000, height: 900, mobile: false }],
    ["live", { width: 768, height: 1024, mobile: false }, true], ["live", MOBILE], ["live", MOBILE, false, true], ["live", SMALL], ["live", SMALL, true], [long, DESKTOP, true], [long, SMALL, true],
    ["lost", DESKTOP], ["lost", MOBILE], ["lost", SMALL, true, true], ["liveNone", SMALL, true], ["missing", SMALL, true], ["missing", { width: 820, height: 1180, mobile: false }],
  ]) {
    const { cdp, problems, logged, requests } = await open(pages[name], HISTORY, view, { dark });
    if (wide) await wideFaces(cdp);
    const label = `${name} at ${view.width}${wide ? " in wide faces" : ""}${dark ? " in the dark" : ""}`;
    const m = await run(cdp, () => {
      const at = (s) => document.querySelector(s).getBoundingClientRect();
      const size = (n) => parseFloat(getComputedStyle(n).fontSize);
      const figure = document.querySelector(".read-fig");
      // The words of the headline, line by line. A display face has room over and under its digits that no ink reaches,
      // so the figure is as tall as its own line.
      const tall = figure.getBoundingClientRect();
      const lines = [];
      const walk = document.createTreeWalker(document.getElementById("reading"), NodeFilter.SHOW_TEXT);
      while (walk.nextNode()) {
        const r = document.createRange();
        r.selectNodeContents(walk.currentNode);
        const large = figure.contains(walk.currentNode);
        if (!walk.currentNode.textContent.trim()) continue;
        lines.push(...[...r.getClientRects()].filter((b) => b.width > 1).map((b) => ({ on: walk.currentNode.parentElement.closest(".plaque") ? "plate" : "page", said: walk.currentNode.textContent.trim().slice(0, 24),
          left: b.left, right: b.right, top: large ? Math.max(b.top, tall.top) : b.top, bottom: large ? Math.min(b.bottom, tall.bottom) : b.bottom })));
      }
      // The falcon in the photograph, which spans 145 to 250 across it and 98 to 288 down, wherever the page puts it.
      const img = document.querySelector(".band .plate img");
      const box = img.getBoundingClientRect();
      const [px, py] = getComputedStyle(img).objectPosition.split(" ").map((v) => parseFloat(v) / 100);
      const s = Math.max(box.width / 800, box.height / 533);
      const [ox, oy] = [(800 * s - box.width) * px, (533 * s - box.height) * py];
      const falcon = { left: box.right - (250 * s - ox), right: box.right - (145 * s - ox), top: box.top + 98 * s - oy, bottom: box.top + 288 * s - oy };
      const meets = (a, b) => a.left < b.right - 0.5 && a.right > b.left + 0.5 && a.top < b.bottom - 0.5 && a.bottom > b.top + 0.5;
      const plate = at(".plaque");
      // The plate's cut, 8 across for 20 down from its right end at the foot, less the yellow along it.
      const seam = parseFloat(getComputedStyle(document.querySelector(".plaque"), "::before").borderRightWidth);
      const cut = (y) => plate.right - seam - (plate.bottom - y) * 0.4;
      return {
        flipped: getComputedStyle(img).transform.startsWith("matrix(-1"), falcon, screen: document.documentElement.clientWidth,
        order: [at("h1").bottom, at("#reading").top, at("#reading").bottom, at("#lede").top, at("#compare").top],
        figure: size(figure), others: Math.max(...[...document.querySelectorAll("#compare *, #tiles *, .scoped *")].filter((n) => n.getClientRects().length && n.childElementCount === 0 && n.textContent.trim()).map(size)),
        overFalcon: [...lines.filter((l) => meets(l, falcon)).map((l) => l.said), ...[".plaque", "#compare", "#tiles .tile"].filter((s) => meets(at(s), falcon))],
        pastCut: lines.filter((l) => l.on === "plate" && l.right > cut(l.top)).map((l) => `${l.said} ${Math.round(l.right)} > ${Math.round(cut(l.top))}`),
        met: lines.flatMap((a, i) => lines.slice(i + 1).filter((b) => meets(a, b)).map((b) => `${a.said} / ${b.said}`)),
        off: lines.filter((l) => l.left < -0.5 || l.right > document.documentElement.clientWidth + 0.5).map((l) => l.said),
        cutOff: [...document.querySelectorAll("#reading, #reading *")].filter((n) => n.scrollWidth > n.clientWidth + 1 && getComputedStyle(n).display !== "inline").map((n) => n.className),
        small: [...document.querySelectorAll("#reading *")].filter((n) => n.childElementCount === 0 && size(n) < 12).map((n) => n.textContent),
      };
    });
    assert.deepEqual(m.order, m.order.slice().sort((a, b) => a - b), `${label}: under the name and over everything gross`);
    if (name === "live") assert.ok(m.figure >= m.others * 2, `${label}: ${m.figure}px over figures of up to ${m.others}px`);
    if (name === "live" && view.width >= DESKTOP.width) full.push(m.figure);
    assert.ok(m.flipped && m.falcon.right <= m.screen + 0.5, `${label}: the falcon looks in at it, whole: ${JSON.stringify(m.falcon)}`);
    assert.deepEqual([m.overFalcon, m.pastCut, m.met, m.off, m.cutOff, m.small], [[], [], [], [], [], []], label);
    const o = await overflow(cdp);
    assert.deepEqual([o.page <= o.vw, o.out], [true, []], `${label}: the page scrolls sideways`);
    await clean(cdp, problems, logged, requests);
    await shotOf(cdp, `lead-${name}-${view.width}${wide ? "-wide" : ""}${dark ? "-dark" : ""}`, "#top");
    await chrome.closePages();
  }
  assert.equal(new Set(full).size, 1, `a wider screen does not make it smaller: ${full}`);
});

// The comparison's bars as drawn: each one's box, Saved's two parts with their tone, and the names under them.
const barsOf = (cdp, host) => run(cdp, (h) => {
  const box = (n) => { const r = n.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, height: r.height, width: r.width }; };
  const tone = (n) => getComputedStyle(n).backgroundColor;
  const pair = document.querySelector(`${h} .pair`);
  return {
    full: box(pair.querySelector(".wo .pf")), ran: box(pair.querySelector(".wi .pf")), track: box(pair.querySelector(".sv .pt")),
    saved: [...pair.querySelectorAll(".sv .gain > span")].map((n) => ({ ...box(n), tone: tone(n), line: getComputedStyle(n).borderStyle })),
    names: [...pair.querySelectorAll(".parts > div")].map((d) => ({ name: d.querySelector("dt").textContent, ms: Number(d.querySelector("dd").dataset.ms), title: d.querySelector("dd").title, time: d.querySelector("dd").textContent, tone: tone(d.querySelector(".sw")), px: parseFloat(getComputedStyle(d).fontSize) })),
    values: [...pair.querySelectorAll(".pval")].map((n) => Number(n.dataset.ms)),
  };
}, host);
test("Saved is a bar of its own, as tall as Full and Ran, from the end of one to the end of the other, with both its parts named", async () => {
  const part = (key) => measured(ALL).reduce((a, r) => a + r.savings[key], 0);
  const parts = [["Commands stooped", part("post_launch_ms")], ["Jobs not launched", part("planner_ms")]];
  assert.ok(parts.every(([, ms]) => ms > 0));
  for (const [view, dark] of [[DESKTOP], [DESKTOP, true], [{ width: 1024, height: 900, mobile: false }], [MOBILE], [SMALL]]) {
    const { cdp } = await open(pages.history, HISTORY, view, { dark });
    const b = await barsOf(cdp, "#compare");
    const label = `at ${view.width}${dark ? " in the dark" : ""}`;
    // Nothing is dashed or a fraction of a bar: both parts are as tall as the bars above them.
    assert.equal(b.saved.length, 2, label);
    for (const s of b.saved) assert.ok(Math.abs(s.height - b.ran.height) <= 0.5 && Math.abs(s.top - b.track.top) <= 0.5 && s.line === "none", `${label}: ${s.height}px of ${b.ran.height}px`);
    assert.ok(Math.abs(b.full.height - b.ran.height) <= 0.5, label);
    // It starts where Ran ends and stops where Full does, with a hair of ground between its parts.
    const [stooped, never] = b.saved;
    assert.ok(Math.abs(stooped.left - b.ran.right) <= 1 && Math.abs(never.right - b.full.right) <= 1, `${label}: ${stooped.left} to ${never.right} against ${b.ran.right} to ${b.full.right}`);
    assert.ok(never.left - stooped.right >= 1, `${label}: the two parts run together`);
    // Each is as wide as its share of Saved, less that hair.
    const room = stooped.width + never.width;
    assert.ok(Math.abs(stooped.width / room - parts[0][1] / (parts[0][1] + parts[1][1])) <= 0.02, `${label}: ${stooped.width} of ${room}`);
    // Under it, in the same order, the name of each part, its time, and its own tone.
    assert.deepEqual(b.names.map(({ name, ms, title }) => [name, ms, title]), parts.map(([name, ms]) => [name, ms, `${fmtN(ms)} ms`]), label);
    assert.deepEqual(b.names.map((n) => n.tone), b.saved.map((s) => s.tone), `${label}: a name in another tone than its part`);
    assert.equal(new Set(b.names.map((n) => n.tone)).size, 2, label);
    assert.ok(b.names.every((n) => n.px >= 13), label);
    await shotOf(cdp, `split-${view.width}${dark ? "-dark" : ""}`, "#compare");
    await chrome.closePages();
  }
  // Each bar has its value. Where the badge leads, Saved is no more than that. Where it has nothing to say, and on a
  // run's own page, Saved is the large figure under the bars as well.
  const lead = await open(pages.live);
  const values = (rows) => [sumOf(rows, "without_ms"), sumOf(rows, "with_ms"), realized(rows)];
  const larger = (cdp) => run(cdp, () => !document.getElementById("figure").hidden);
  assert.deepEqual([(await barsOf(lead.cdp, "#compare")).values, await larger(lead.cdp)], [values(ROWS.live), false]);
  await chrome.closePages();
  const own = await open(pages.single, ADDRESS.single);
  assert.deepEqual([(await barsOf(own.cdp, "#compare")).values, await larger(own.cdp)], [values([SINGLE]), true]);
  assert.equal(await textOf(own.cdp, "compare-scope"), "", "one run needs no word for which runs");
  await chrome.closePages();
  // Keep the page receiving the click active: press waits for animation
  // frames, which Chrome can suspend after another target opens.
  const older = await open(pages.history);
  assert.deepEqual([(await barsOf(older.cdp, "#compare")).values, await larger(older.cdp)], [values(ALL), true]);
  // The same bar in an opened run, where a part with nothing in it is a measured zero and still has its name.
  const r = paged(SORTED).find((x) => isMeasured(x) && x.savings.post_launch_ms > 0 && x.savings.planner_ms === 0);
  await press(older.cdp, `#rows tr.run[data-key="${keyOf(r)}"] .toggle`);
  const small = await barsOf(older.cdp, "tr.detail");
  assert.equal(small.saved.length, 1);
  assert.ok(Math.abs(small.saved[0].height - small.ran.height) <= 0.5);
  assert.deepEqual(small.names.map((n) => [n.name, n.time]), [["Commands stooped", small.names[0].time], ["Jobs not launched", "0 s"]]);
  assert.deepEqual([small.names[0].ms, small.values], [r.savings.post_launch_ms, [r.comparison.without_ms, r.comparison.with_ms, r.savings.realized_ms]]);
  await chrome.closePages();
  // Nothing saved draws no part and names none, and its value is a measured zero.
  const zero = await open(pages.zeroAlone);
  assert.deepEqual(await run(zero.cdp, () => [document.querySelectorAll("#compare .gain, #compare .parts").length, document.querySelector("#compare .sv .pval").textContent]), [0, "0 s"]);
});

test("a filter says beside the comparison which runs it adds up", async () => {
  const { cdp } = await openLive("history");
  const scope = () => textOf(cdp, "compare-scope");
  assert.match(await scope(), /^Gross, for all 124 kept run attempts, from 2 Nov to 30 Dec 2026$/);
  await setField(cdp, "#f-source", "merge_queue");
  const queued = ALL.filter((r) => r.run.ref_kind === "merge_queue").length;
  assert.equal(await scope(), `Gross, for the ${queued} of 124 kept run attempts the filters match`);
  await setField(cdp, "#f-query", "no-such-branch");
  assert.equal(await scope(), "");
});

test("only the page itself may say whether its badge figure is current, and only with yes or no", async () => {
  const REFUSAL = "This report's data did not match the expected format, so nothing is shown.";
  const good = report(MIX.paired, {}, { badge: CURRENT_BADGE });
  assert.equal(good.summary.badge_live, true);
  const say = (value, more = {}) => ({ ...good, summary: { ...good.summary, badge_live: value, ...more } });
  for (const [name, body] of Object.entries({
    "null": say(null), "a word": say("true"), "a number": say(1), "a list": say([]), "an object": say({ live: true }),
    "a reading outside its shape": say(true, { badge_snapshot: { ...CURRENT_BADGE, handle: "private" } }), "a reading of no jobs": say(true, { badge_snapshot: reading(1, 0, 0) }),
    "no reading beside it": (({ badge_snapshot: _, ...summary }) => ({ ...good, summary }))(good.summary),
    "another field of its own": say(true, { badge_read_at: NOW_S }), "a field beside the report's": { ...good, badge_live: true },
    "on a run": { ...good, rows: [{ ...good.rows[0], badge_live: true }, good.rows[1]] },
  })) {
    const { cdp, problems } = await open(mirror(body));
    assert.deepEqual(problems, [], name);
    assert.equal(await textOf(cdp, "main"), REFUSAL, name);
    await chrome.closePages();
  }
  // On one attempt's own page there is nowhere to say it.
  const { cdp: own } = await open(mirror({ ...FIXTURES.single, badge_live: true }), ADDRESS.single);
  assert.equal(await textOf(own, "main"), REFUSAL);
  // Said as it should be, yes and no, each is drawn, so each refusal above is the shape's.
  for (const [body, state] of [[good, "current"], [say(true, { badge_snapshot: null }), "none"], [say(false), "dated"], [say(false, { badge_snapshot: null }), "missing"]]) {
    const { cdp } = await open(mirror(body));
    assert.equal((await badgeOf(cdp)).state, state);
  }
  // An answer to a question never says it. One that does is not the service's, and what is drawn stays.
  const loose = report(READING_DEEP, { source: "branch" }, { badge: reading(NOW_S, 1) });
  const { cdp, live } = await openLive("live", { reply: () => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify(loose) }) });
  await setField(cdp, "#f-source", "branch");
  assert.equal(live.wire.length, 1);
  assert.match((await noticeOf(cdp))?.words ?? "the answer was taken", /the answer did not match the expected format/);
  assert.deepEqual(await badgeOf(cdp), CURRENT_DRAWN);
});

test("a badge reading outside the service's closed shape is refused, as the service refuses it", async () => {
  // Every shape collector/internal/hosted/schema_test.go refuses, on an attempt that is otherwise sound, and as the
  // report's own newest reading: the page draws nothing but its refusal. A repeated key is not here: JSON.parse keeps
  // the last one, so the page cannot see it, and the service refuses such a record before it is stored.
  const refused = {
    array: [], "a number": 7,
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
  const good = report(MIX.paired);
  for (const [name, reading] of Object.entries(refused)) {
    for (const [where, copy] of [
      ["on an attempt", { ...good, rows: [{ ...good.rows[0], badge_snapshot: reading }, good.rows[1]] }], ["as the newest", { ...good, summary: { ...good.summary, badge_snapshot: reading } }],
    ]) {
      const { cdp, problems } = await open(mirror(copy));
      assert.deepEqual(problems, [], `${name} ${where}`);
      assert.equal(await textOf(cdp, "main"), REFUSAL, `${name} ${where}`);
    }
  }
  // An attempt carries a reading or none, never an empty one, and a version 1 record never carries one.
  for (const row of [{ ...good.rows[0], badge_snapshot: null }, { ...MIX.older, badge_snapshot: { as_of: 1, jobs: 1, net_saved_ms: 0 } }]) {
    const { cdp } = await open(mirror({ ...good, rows: [row, good.rows[1]] }));
    assert.equal(await textOf(cdp, "main"), REFUSAL);
  }
  // The same attempts with a reading at the service's own bounds are drawn, so each refusal above is the shape's.
  for (const reading of [{ as_of: 1, jobs: 1, net_saved_ms: 0 }, { as_of: 253402300799, jobs: Number.MAX_SAFE_INTEGER, net_saved_ms: -Number.MAX_SAFE_INTEGER }]) {
    const { cdp, problems } = await open(mirror(report([{ ...MIX.paired[0], badge_snapshot: reading }, MIX.paired[1]])));
    assert.deepEqual(problems, []);
    const b = await badgeOf(cdp);
    assert.deepEqual([b.state, b.figure, b.ms, b.title], ["dated", "No net saving", String(reading.net_saved_ms), `${fmtN(reading.net_saved_ms)} ms`]);
  }
});

test("a breakdown line or a day whose runs measured nothing says so, beside lines and days that did", async () => {
  const { cdp, live, problems, logged, requests } = await openLive("whereMixed");
  await clean(cdp, problems, logged, requests);
  assert.equal(await textOf(cdp, "where-note"), "Select a name to show only its runs.");
  // Lines with nothing measured say Not measured, keep their attempts counted, and sort below every measured line.
  const workflows = await splitOf(cdp, "by-workflow");
  assert.deepEqual(workflows.map((l) => l[0]), ["CI", "Release"]);
  assert.match(workflows[0][3], /^55 s 100%/);
  assert.deepEqual(workflows[1], ["Release", "1", "Not measured3 untimed, left out"]);
  const sources = await splitOf(cdp, "by-source");
  assert.deepEqual(sources.map((l) => l[0]), ["Branches", "Pull requests"]);
  assert.deepEqual(sources[1].slice(1), ["2", "Not measured6 untimed, left out"]);
  assert.deepEqual((await splitOf(cdp, "by-pr")).map((l) => l.slice(1)), [["2", "Not measured6 untimed, left out"]]);
  assert.deepEqual(await splitOf(cdp, "by-branch"), [["main", "4", "$0.0018", "55 s 100%3 untimed, left out"]]);
  assert.equal(await run(cdp, () => document.getElementById("branch-cover")), null, "every run here has a branch name");
  // Such a line has neither a cost nor a Saved, and says so once, in one cell under both; a measured line keeps both.
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#by-workflow tbody tr")].map((tr) => [...tr.children].map((c) => c.colSpan))), [[1, 1, 1, 1], [1, 1, 2]]);
  // A day with nothing measured, and the days before anything was, are not measured; a measured zero is 0 s.
  assert.deepEqual(await daysOf(cdp), [
    ["23 Nov 2026", "1", "Not measured", "Not measured"], ["26 Nov 2026", "1", "22 s", "22 s"], ["28 Nov 2026", "1", "0 s", "22 s"],
    ["3 Dec 2026", "2", "Not measured", "22 s"], ["11 Dec 2026", "1", "33 s", "55 s"],
  ]);
  assert.equal(await textOf(cdp, "readout-runs"),
    "The 6 runs on this page, left to right as listed: jobs above, Saved below. Job outcomes were not recorded for these runs. A hollow mark below is a run not measured. Select a column to open its row.");
  // The chart's readout says the same, at the days a reader points to.
  const rows = ROWS.whereMixed;
  const [lo] = dayRange(rows);
  const point = async (day) => (await hoverDay(cdp, rows, lo + day)).readout;
  assert.equal(await point(0), "By the end of 23 Nov 2026: nothing measured yet. That day: 1 run attempt, none measured.");
  assert.equal(await point(5), "By the end of 28 Nov 2026: 22 s saved (22 s stooped, 0 s not launched). That day: 1 run attempt, 0 s saved.");
  assert.equal(await point(10), "By the end of 3 Dec 2026: 22 s saved (22 s stooped, 0 s not launched). That day: 2 run attempts, none measured.");
  // The lines a breakdown leaves out may have measured less or nothing, and it says so without telling them apart.
  const history = await open(pages.history);
  const pulls = new Set(ALL.filter((r) => r.run.pr_number !== null).map((r) => r.run.pr_number)).size;
  assert.equal(await run(history.cdp, () => document.querySelector("#by-pr .more-note").textContent), `${pulls - 8} more in view, with less saved or none measured.`);
  // A branch line counts every push GitHub gave that name for, and leads to them. The line under the breakdown says how
  // many attempts in view it gave a name for at all.
  const pushed = [...Map.groupBy(ALL.filter((r) => r.run.ref_kind === "branch" && r.branch), (r) => r.branch)].sort(([, a], [, b]) => realized(b) - realized(a)).slice(0, 8);
  assert.ok(pushed.length > 0);
  assert.deepEqual(await run(history.cdp, () => [...document.querySelectorAll("#by-branch tbody tr")].map((tr) => {
    const a = tr.querySelector("a.drill");
    return [a.textContent, a.getAttribute("href"), tr.children[1].textContent, Number(tr.querySelector("td:last-child .num").title.replace(/[^0-9]/g, ""))];
  })), pushed.map(([name, runsOf]) => [name, `#ledger?${new URLSearchParams({ source: "branch", q: name })}`, String(runsOf.length), realized(runsOf)]));
  assert.equal(await textOf(history.cdp, "branch-cover"), `GitHub gave a branch name for ${ALL.filter((r) => r.branch).length} of the 124 run attempts in view, so pushes without one are not on a line here.`);
  // On a 320 px screen with wide fallback faces, breakdowns with lines that measured nothing fit.
  for (const name of ["whereMixed", "noneMeasured", "outcomes", "unnamed"]) {
    const small = await open(pages[name], HISTORY, SMALL);
    await wideFaces(small.cdp);
    const o = await overflow(small.cdp);
    assert.ok(o.page <= o.vw, `${name}: the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
    assert.deepEqual(o.out, [], `${name}: elements leave the screen`);
    await shotOf(small.cdp, `where-small-${name}`, "#where");
  }
  assert.equal(live.wire.length, 0);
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
// A chart's figures, opened from the keyboard: the summary takes focus and Enter opens it.
async function figuresByKeyboard(cdp, chart) {
  const summary = `#${chart} details.data summary`;
  await run(cdp, (s) => document.querySelector(s).focus(), summary);
  assert.equal(await run(cdp, (s) => document.activeElement.matches(s), summary), true, "the figures take focus");
  await key(cdp, "Enter");
  assert.equal(await run(cdp, (c) => document.querySelector(`#${c} details.data`).open, chart), true, "Enter opens the figures");
}
const dailyFiguresByKeyboard = async (cdp) => {
  await figuresByKeyboard(cdp, "chart-days");
  return daysOf(cdp);
};
const near = (a, b) => Math.abs(a - b) <= 0.051;

// Saved to date is drawn from the first day with a measured run: before it there is no Saved, which is not a Saved of
// zero, and a measured zero is drawn as zero. A historical shadow estimate is a series of its own, so older records
// that hold one draw it whether or not anything was measured.
test("the daily chart draws Saved from the first measured day, keeps a shadow line of its own, and marks only what was measured", async () => {
  // Older records only, one of them holding a shadow estimate: the shadow line alone, no Saved shapes, no point where a
  // reader points, and a readout that says Saved is not measured.
  const old = ROWS.uncompared;
  assert.ok(old.every((r) => r.v === 1) && projectedOf(old) === 195340, "older records only, with a shadow estimate");
  const one = await open(pages.uncompared);
  await clean(one.cdp, one.problems, one.logged, one.requests);
  const resting = "From 29 Nov to 29 Dec 2026: Saved is not measured, as these records carry no Full and Ran timings. Historical shadow estimate 3 m 15 s, not added.";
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
  assert.equal(await textOf(one.cdp, "readout-days"), resting);
  // The keyboard reaches the same figures through the daily table: each day not measured, and the estimate on its day.
  const oldDays = await dailyFiguresByKeyboard(one.cdp);
  assert.equal(oldDays.length, old.length);
  assert.deepEqual(oldDays.filter((cells) => cells[2] !== "Not measured" || cells[3] !== "Not measured"), []);
  assert.deepEqual(oldDays.find(([day]) => day === "21 Dec 2026"), ["21 Dec 2026", "1", "Not measured", "Not measured", "3 m 15 s"]);
  // And the jobs of each day the same way.
  await figuresByKeyboard(one.cdp, "chart-jobs");

  // Three days before the first measured run: Saved starts at that day, from zero, and nothing is drawn before it.
  const mixed = ROWS.whereMixed;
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
  assert.equal(chart.readout, "From 23 Nov to 11 Dec 2026: 55 s saved, 55 s in stooped commands and 0 s in jobs not launched.");
  // Pointing before it: the guide, no point, and nothing measured yet, whether the day had attempts or none.
  for (const [day, words] of [[mlo, "That day: 1 run attempt, none measured."], [mlo + 1, "No run attempts that day."]]) {
    at = await hoverDay(two.cdp, mixed, day);
    assert.deepEqual([at.guide, at.dot], ["visible", "hidden"], `day ${day - mlo}`);
    assert.match(at.readout, new RegExp(`: nothing measured yet\\. ${escapeRe(words)}$`));
  }
  // From it on, the point sits on Saved to date, the top of the two areas: on its first day, on a measured zero day,
  // and on a day after it with nothing measured.
  const top = chart.saved["a-planner"];
  for (const day of [firstMeasured, firstMeasured + 2, firstMeasured + 7]) {
    at = await hoverDay(two.cdp, mixed, day);
    const end = dayX(chart, mixed, day + 1);
    assert.deepEqual([at.guide, at.dot], ["visible", "visible"], `day ${day - mlo}`);
    assert.ok(near(at.cx, end) && near(at.cy, yAt(top, end)) && at.cy < chart.base - 10, `day ${day - mlo}: the point ${at.cx},${at.cy} is on Saved to date`);
  }
  await shotOf(two.cdp, "trend-late-start", "#chart-days");

  // A measured zero is a point on the zero line, on its own day and on a later day with nothing measured.
  const zeroRows = ROWS.zeroBeside;
  const zero = await open(pages.zeroBeside);
  await clean(zero.cdp, zero.problems, zero.logged, zero.requests);
  chart = await dayChart(zero.cdp);
  const [zlo, zhi] = dayRange(zeroRows);
  assert.equal(chart.readout, "From 28 Nov to 1 Dec 2026: 0 s saved, 0 s in stooped commands and 0 s in jobs not launched.");
  for (const [day, words] of [[zlo, "0 s saved (0 s stooped, 0 s not launched). That day: 1 run attempt, 0 s saved."], [zhi, "0 s saved (0 s stooped, 0 s not launched). That day: 1 run attempt, none measured."]]) {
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

  // Over the whole history the chart spans every day kept, not the days of the page: from its first measured day to its
  // last, and to a Saved to date that is the headline's own.
  const history = await open(pages.history);
  chart = await dayChart(history.cdp);
  const [first, last] = dayRange(ALL);
  const begun = Math.min(...measured(ALL).map((r) => utcDay(r.run.started_at)));
  for (const shape of Object.values(chart.saved)) {
    assert.ok(near(Math.min(...shape.map(([x]) => x)), dayX(chart, ALL, begun)));
    assert.ok(near(Math.max(...shape.map(([x]) => x)), dayX(chart, ALL, last + 1)));
  }
  assert.ok(begun <= first + 1 && last - first > 50);
  assert.equal((await daysOf(history.cdp)).at(-1)[3], await textOf(history.cdp, "saved"));

  // On a 320 px screen with wide fallback faces the shadow line is drawn and its longer readout fits.
  const small = await open(pages.uncompared, HISTORY, SMALL);
  await wideFaces(small.cdp);
  chart = await dayChart(small.cdp);
  assert.deepEqual([chart.shadow.length, chart.saved, chart.readout], [1, {}, resting]);
  at = await hoverDay(small.cdp, old, shadowDay);
  assert.deepEqual([at.guide, at.dot], ["visible", "hidden"]);
  assert.deepEqual(await spill(small.cdp, "#readout-days, #readout-jobs, #readout-runs"), [], "a readout leaves its box");
  const o = await overflow(small.cdp);
  assert.ok(o.page <= o.vw, `the page scrolls sideways: ${o.page} > ${o.vw}; ${o.out.join("; ")}`);
  assert.deepEqual(o.out, [], "elements leave the screen");
  await clean(small.cdp, small.problems, small.logged, small.requests);
  await shotOf(small.cdp, "trend-shadow-only-small", "#chart-days");
});

// ---------- projects whose CI is not GitHub's
// What only a GitHub report speaks of, and the one figure only its README badge has. The site a project's source is
// kept on is part of its name, which is drawn in parts so that it can break between them, so it is taken out first.
const BORROWED = /GitHub|\bActions\b|\bnet\b|planner|attempt|shadow|Namespace|\boverage\b|launch|badge|webhook/gi;
const borrowedBy = async (cdp, { repo }) => [...new Set((await wordsOf(cdp)).replaceAll(repo.split("/")[0], "").match(BORROWED))];
// What a reader can see or hear of the report's own figures once everything that opens is open. A part with nothing to
// show is not on the page, and how a figure is worked out is said whether or not this report has one.
const heardOf = (cdp) => run(cdp, () => {
  document.getElementById("method").hidden = true;
  for (const d of document.querySelectorAll("details")) d.open = true;
  const shown = [...document.querySelectorAll("[title], [aria-label]")].filter((n) => n.getClientRects().length);
  return [document.title, document.body.innerText, ...shown.flatMap((n) => [n.getAttribute("title") ?? "", n.getAttribute("aria-label") ?? ""])].join(" ");
});
// The links that leave for anywhere but the addresses the service gave this project: its home, its runs, its commits
// and its changes. Stoop's own site is the one other place a report leads to.
const strays = async (cdp, { provider, rows }) => {
  const known = new Set([provider.home, ...rows.flatMap((r) => [r.url, r.commit && provider.commits + r.commit, r.run.pr_number && provider.changes + r.run.pr_number])]);
  const out = await run(cdp, () => [...document.querySelectorAll("a[href]")].filter((a) => a.origin !== location.origin).map((a) => a.href));
  return [...new Set(out)].filter((href) => !known.has(href) && !href.startsWith("https://stoop.build/"));
};
const RESULTS = { success: "Succeeded", failure: "Failed", cancelled: "Cancelled" };
const resultText = ({ facts, snapshot }) => (facts === null ? "Not reported" : !snapshot ? RESULTS[facts.conclusion] : facts.conclusion === "running" ? "Not reported last seen running" : `${RESULTS[facts.conclusion]} as last seen`);
// "PR #209", or "MR !213" where a pull request is a merge request.
const changeText = ({ change, mark }, n) => `${change.split(" ").map((w) => w[0].toUpperCase()).join("")} ${mark}${n}`;
const UNREADABLE = "This report's data did not match the expected format, so nothing is shown.";
// One run of a project on its own page, by the name of its fixture.
const openRun = (name, view = DESKTOP, opts = {}) => open(pages[name], ADDRESS[name], view, opts);
const jobLines = ({ full, mixed, stooped, other }) => [["Ran in full", `${full}`], ["Mixed", `${mixed}`], ["Stooped", `${stooped}`], ["Other", `${other}`]];

for (const [id, provider] of Object.entries(PROVIDERS)) {
  test(`a ${provider.name} report is told in that CI's words, from its own ${provider.run}s, and links out only to them`, async () => {
    const p = PROJECT[id];
    const { repo, rows } = p;
    const { cdp, live, problems, logged, requests } = await openProject(id);
    assert.deepEqual(live.wire, [], "opening the report asks for nothing");
    assert.deepEqual(await run(cdp, () => [document.title, ...["title", "lede"].map((i) => document.getElementById(i).textContent)]), [
      `${repo} on ${provider.name} · stoop reports`, repo, `The command work this project's ${provider.name} jobs would run in full, what ran, and what Stoop left out, as the jobs reported it.`,
    ]);
    const all = (figure) => rows.reduce((sum, r) => sum + figure(r), 0);
    assert.deepEqual([await msOf(cdp, "#cmp-full"), await msOf(cdp, "#cmp-ran"), await msOf(cdp, "#saved"), await msOf(cdp, "#reported")],
      [sumOf(rows, "without_ms"), sumOf(rows, "with_ms"), realized(rows), all((r) => r.net_ms)]);
    assert.equal(await textOf(cdp, "jobs-n"), `${fmtN(all((r) => r.totals.jobs))} jobs`);
    assert.match(await scopeOf(cdp), new RegExp(`^${rows.length} ${provider.run}s first seen from `));
    // Every run is drawn under its own key, and leads to its own page here and to its provider, its change and nothing else.
    assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#rows tr.run")].map((tr) => ({
      key: tr.dataset.key, own: tr.querySelector(".c-run > a").getAttribute("href"), result: tr.querySelector(".c-result").textContent, saved: tr.querySelector(".c-saved .num")?.title.match(/^([0-9,]+) ms: Full minus Ran/)?.[1].replaceAll(",", "") ?? null,
      out: [...tr.querySelectorAll("a[href^='http']")].map((a) => [a.textContent, a.getAttribute("href")]),
    }))), paged(rows.slice().sort(newest)).map((r) => ({
      key: r.key, own: `${provider.path}/-/runs/${r.key}`, result: resultText(r), saved: isMeasured(r) ? `${r.savings.realized_ms}` : null,
      out: [...(r.url ? [[provider.name, r.url]] : []), ...(r.run.pr_number ? [[changeText(provider, r.run.pr_number), provider.changes + r.run.pr_number]] : [])],
    })));
    assert.deepEqual(await borrowedBy(cdp, p), [], "words that are only GitHub's");
    assert.deepEqual(await strays(cdp, p), [], "links to somewhere the service did not name");
    await clean(cdp, problems, logged, requests);
    await shot(cdp, `project-${id}`);
  });
}

test("a project's list turns, filters, searches and orders by its own names, one question each, and Back undoes them", async () => {
  const rows = PROJECT.gitlab.rows.slice().sort(newest);
  // A filter by workflow is only GitHub's. An address that carries one opens the whole project, and asks for nothing.
  const { cdp, live, problems, logged, requests } = await openProject("gitlab", { url: `${ADDRESS.gitlab}#ledger?workflow=101` });
  await answered(cdp);
  assert.deepEqual(live.asked(), []);
  assert.equal(await run(cdp, () => document.getElementById("f-workflow")?.getClientRects().length ?? 0), 0);
  const from = (kind) => rows.filter((r) => r.run.ref_kind === kind);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#f-source option")].map((o) => [o.value, o.textContent])), [
    ["all", `All sources (${rows.length})`], ["pull_request", `Merge requests (${from("pull_request").length})`], ["merge_queue", `Merge train (${from("merge_queue").length})`],
    ["branch", `Branches (${from("branch").length})`], ["tag", `Tags (${from("tag").length})`], ["other", "Not recorded (0)"],
  ]);
  const listed = async (want, label) => assert.deepEqual(await keysShown(cdp), want.map((r) => r.key), label);
  await listed(paged(rows), "as it opened");
  await go(cdp, "next");
  await listed(paged(rows, 2), "the second page");
  assert.equal(await msOf(cdp, "#saved"), realized(rows), "turning the page moves no total");
  const trains = from("merge_queue");
  await setField(cdp, "#f-source", "merge_queue");
  await listed(trains, "the merge train");
  assert.equal(await msOf(cdp, "#saved"), realized(trains));
  assert.match(await scopeOf(cdp), new RegExp(`^${trains.length} of ${rows.length} pipelines match the filters, first seen .+ Filters: Merge train\\.`));
  await setField(cdp, "#f-source", "all");
  // A search is by any of the four names a pipeline goes by: its merge request, with its own mark, its number, its
  // commit or its branch.
  const [one] = trains;
  const searches = [
    [`!${one.run.pr_number}`, (r) => r.run.pr_number === one.run.pr_number], [one.key, (r) => r === one], [one.commit.slice(0, 10), (r) => r === one],
    ["Gift-Notes", (r) => r.branch.includes("gift-notes")],
  ];
  for (const [words, named] of searches) {
    await setField(cdp, "#f-query", words);
    assert.ok(rows.some(named) && !rows.every(named), words);
    await listed(paged(rows.filter(named)), words);
  }
  await setField(cdp, "#f-query", "no-such-branch");
  await listed([], "nothing by that name");
  assert.match(await scopeOf(cdp), new RegExp(`^No pipeline matches the filters\\. ${rows.length} pipelines are kept\\. Filters: “no-such-branch”\\.`));
  assert.equal(await textOf(cdp, "saved"), "Not measured");
  await run(cdp, () => history.back());
  await until(cdp, () => document.getElementById("f-query").value === "Gift-Notes");
  await answered(cdp);
  await listed(paged(rows.filter(searches[3][1])), "back to the last search");
  await setField(cdp, "#f-query", "");
  await press(cdp, "#runs .sort[data-sort='saved']");
  await answered(cdp);
  const saved = (r) => (isMeasured(r) ? r.savings.realized_ms : -1);
  assert.deepEqual((await keysShown(cdp)).map((k) => saved(rows.find((r) => r.key === k))), paged(rows.map(saved).sort((a, b) => b - a)));
  const words = searches.map(([w]) => `page=1 search:${w}`);
  assert.deepEqual(live.asked(), ["page=2", "page=1&source=merge_queue", "page=1", ...words, "page=1 search:no-such-branch", words[3], "page=1", "page=1&sort=saved"]);
  assert.equal(await noticeOf(cdp), null);
  assert.deepEqual(await borrowedBy(cdp, PROJECT.gitlab), []);
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("a project stays itself when a later answer names it another way, and an answer from anywhere else is refused", async () => {
  // The service looks a Bitbucket repository's name up as it answers, and falls back on its IDs, with nowhere to link to.
  const { provider, rows } = PROJECT.bitbucket;
  const branches = rows.filter((r) => r.run.ref_kind === "branch").sort(newest);
  assert.ok(branches.length > 0 && branches.length < rows.length);
  const answeredBy = (p) => (_, { url, search, rates }) => {
    const { status, body } = askProject({ ...p, rows }).answer(new URL(url).search, search, rates);
    return { status, headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
  };
  const headed = (cdp) => run(cdp, () => [document.title, ...["title", "lede"].map((i) => document.getElementById(i).textContent), document.getElementById("repo-link")?.href ?? null]);
  for (const [opened, later] of [["bitbucket", "idsOnly"], ["idsOnly", "bitbucket"]]) {
    const { cdp, live, problems, logged, requests } = await openProject(opened, { reply: answeredBy(PROJECT[later]) });
    const before = await headed(cdp);
    await setField(cdp, "#f-source", "branch");
    assert.equal(await noticeOf(cdp), null, `${opened}, then ${later}`);
    assert.deepEqual(await keysShown(cdp), branches.map((r) => r.key));
    assert.equal(await msOf(cdp, "#saved"), realized(branches));
    assert.deepEqual(await headed(cdp), before, "the page keeps the name and the links it opened with");
    await clean(cdp, problems, logged, requests, live.allowed);
  }
  for (const [what, elsewhere] of Object.entries({
    "another repository": { provider: { ...provider, path: PROVIDERS.buildkite.path.replace("buildkite", "bitbucket") } }, "another provider": { provider: { ...PROVIDERS.gitlab, path: provider.path } },
  })) {
    const { cdp } = await openProject("bitbucket", { reply: answeredBy({ ...PROJECT.bitbucket, ...elsewhere }) });
    const before = await keysShown(cdp);
    await setField(cdp, "#f-source", "branch");
    assert.deepEqual(await noticeOf(cdp), { words: "The report with those filters could not be loaded: the answer did not match the expected format. What is shown is as it was.", act: "Try again", href: null }, what);
    assert.deepEqual(await keysShown(cdp), before, what);
  }
});

test("a project's run opens on what its jobs and its provider said of it, and says where the rest is", async () => {
  for (const id of ["gitlab", "buildkite"]) {
    const { provider } = PROJECT[id];
    const r = LATEST[id];
    const t = r.totals;
    const { cdp, live, problems, logged, requests } = await openProject(id);
    await press(cdp, `#rows tr.run[data-key="${r.key}"] .toggle`);
    const facts = await factsOf(cdp);
    assert.deepEqual(facts[`Jobs that reported (${t.jobs})`], jobLines(r.breakdown.jobs));
    assert.deepEqual(facts[`Commands (${t.commands})`].slice(0, 6), [
      ["Stooped", `${t.skipped}`], ["Stooped on a shared pass", `${r.shared}`], ["Ran", `${t.ran}`], ["Exited early", `${t.exited_early}`], ["Failed", `${t.failed}`], ["Without both timings", `${r.savings.unknown}`],
    ]);
    const detail = await run(cdp, () => ({ words: document.querySelector("tr.detail").textContent, links: [...document.querySelectorAll("tr.detail .links a")].map((a) => a.getAttribute("href")), commands: document.querySelectorAll("tr.detail .cmd-table tbody tr").length }));
    // GitLab is asked about all of a pipeline's jobs only on that pipeline's page. A Buildkite job can send its build's.
    if (id === "gitlab") assert.match(detail.words, /All jobs at GitLabRead on the pipeline's own page\./);
    else {
      assert.deepEqual(facts["All jobs at Buildkite (9)"], [["Finished, not failed", "4"], ["Failed", "0"], ["Waiting or running", "3"], ["Skipped by Buildkite", "2"], ["Recorded job time", "not known"]]);
      assert.match(detail.words, /As one of its jobs read them, before the build ended\./);
    }
    assert.deepEqual(detail.links, [
      `${provider.path}/-/runs/${r.key}`, ...(r.url ? [r.url] : []), provider.commits + r.commit, provider.changes + r.run.pr_number, `${provider.path}/-/runs/${r.key}/data.json`,
    ]);
    assert.equal(detail.commands, t.commands);
    assert.deepEqual(await borrowedBy(cdp, PROJECT[id]), []);
    assert.deepEqual(live.wire, [], "opening a run asks for nothing");
    await clean(cdp, problems, logged, requests);
    await shotOf(cdp, `project-${id}-run-open`, "#rows tr.detail");
  }
});

for (const name of ["gitlabRun", "circleciRun", "buildkiteRun", "bitbucketRun"]) {
  const [p, r, given = r.facts?.jobs ?? null] = PROJECT_RUNS[name];
  const { provider, repo } = p;
  test(`a ${provider.name} ${provider.run} has a page of its own, with every command its jobs published and what ${provider.name} said of all its jobs`, async () => {
    const Run = capital(provider.run);
    const { cdp, problems, logged, requests } = await openRun(name);
    // A name of 36 characters is a name to find, not to read: the heading has the first of it, and the facts the whole.
    const heading = `${Run} ${/^[0-9]+$/.test(r.key) ? r.key : `${r.key.slice(0, 8)}…`}`;
    assert.deepEqual(await run(cdp, () => [document.title, ...["title", "lede", "crumb-run"].map((i) => document.getElementById(i).textContent)]), [
      `${heading} · ${repo} · stoop reports`, heading, `One ${provider.run} in ${repo}, on ${provider.name}: its command work in full against the work that ran.`, heading,
    ]);
    assert.deepEqual(await run(cdp, () => [document.getElementById("back").textContent, document.getElementById("back").getAttribute("href"), document.getElementById("crumb-repo").getAttribute("href")]), [`All ${provider.run}s`, provider.path, provider.path]);
    assert.deepEqual([await msOf(cdp, "#cmp-full"), await msOf(cdp, "#cmp-ran"), await msOf(cdp, "#saved")], [r.comparison.without_ms, r.comparison.with_ms, r.savings.realized_ms]);
    const facts = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("#attempt .facts section")].map((s) => [
      s.querySelector("h4").textContent, s.querySelector("dl") ? Object.fromEntries([...s.querySelectorAll("dl > div")].map((d) => [d.querySelector("dt").textContent, d.querySelector("dd").textContent])) : s.querySelector("p").textContent,
    ])));
    const origin = facts["Where it came from"];
    assert.deepEqual([origin[`${Run} ID`], origin.Result, origin.Branch, origin.Commit], [r.key, resultText(r), r.branch, r.commit.slice(0, 7)]);
    assert.deepEqual(Object.entries(facts[`Jobs that reported (${r.totals.jobs})`]), jobLines(r.breakdown.jobs));
    if (given === null) assert.equal(facts[`All jobs at ${provider.name}`], `Not known: ${provider.name} gave this page no jobs for the ${provider.run}.`);
    else {
      assert.deepEqual(facts[`All jobs at ${provider.name} (${given.total}${given.truncated ? " read" : ""})`], {
        "Finished, not failed": `${given.total - given.not_run - given.pending - given.failed}`, Failed: `${given.failed}`, "Waiting or running": `${given.pending}`, [`Skipped by ${provider.name}`]: `${given.not_run}`,
        "Recorded job time": given.runner_ms === null ? "not known" : "30 m 34 s",
      });
    }
    assert.equal(await run(cdp, () => document.querySelectorAll("#attempt-commands .cmd-table tbody tr").length), r.totals.commands);
    const links = await run(cdp, () => [...document.querySelectorAll("#attempt .links a")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("download")]));
    const n = r.run.pr_number;
    const slug = repo.replace(/\//g, "-");
    assert.deepEqual(links, [
      ...(r.url ? [[`${Run} on ${provider.name}`, r.url, null]] : []), [`Commit ${r.commit.slice(0, 7)}`, provider.commits + r.commit, null], [`${capital(provider.change)} ${provider.mark}${n}`, `${provider.changes}${n}`, null],
      [`This ${provider.run} as JSON`, `${provider.path}/-/runs/${r.key}/data.json`, `${slug}-${provider.run}-${r.key}.json`],
      [`${Run}s for ${provider.change} ${provider.mark}${n}`, `${provider.path}#ledger?q=${encodeURIComponent(provider.mark).replace("!", "%21")}${n}`, null], [`${Run}s of this commit`, `${provider.path}#ledger?q=${r.commit}`, null],
    ]);
    assert.deepEqual(await borrowedBy(cdp, p), []);
    assert.deepEqual(await strays(cdp, p), []);
    await clean(cdp, problems, logged, requests);
    await shot(cdp, `project-run-${provider.id}`);
  });
}

test("jobs on an older Stoop are counted with what they reported, and the timings they did not send are never a zero", async () => {
  const words = "the jobs of these workflows sent no Full and Ran timings";
  const { cdp, problems, logged, requests } = await openProject("olderJobs");
  const h = await headlineOf(cdp);
  assert.deepEqual([h.state, h.saved, h.word, h.note, h.cover, h.meter, h.bars], ["none", "Not measured", true, words, "6 workflows with no timings left out", false, 0]);
  assert.equal(await msOf(cdp, "#reported"), OLDER_JOBS.reduce((sum, r) => sum + r.net_ms, 0));
  assert.deepEqual((await tallyLines(cdp)).Saved, ["Not measured", "no Full and Ran timings in view"]);
  const drawn = await run(cdp, () => [...document.querySelectorAll("#rows tr.run")].map((tr) => [".c-source", ".c-cmp", ".c-saved"].map((s) => tr.querySelector(s).textContent)));
  // Some of them name a branch by its whole ref, and one names nothing. What its jobs reported stands under a Saved
  // that says it is not measured, and never in its place.
  assert.deepEqual(drawn, OLDER_JOBS.slice().sort(newest).map((r) => [
    r.branch === null ? "Source not recorded" : r.branch.replace("refs/heads/", ""), "No timings", `Saved Not measured${r.totals.skipped === 4 ? "2 m 26 s" : "1 m 24 s"} job-reported`,
  ]));
  assert.ok(Object.values(await sumsOf(cdp)).every(([figure]) => figure === null), "nothing measured is no energy, not none");
  assert.doesNotMatch(await wordsOf(cdp), /refs\/heads/);
  await clean(cdp, problems, logged, requests);
  await shot(cdp, "project-older-jobs");
  const one = await openRun("olderJobsRun");
  assert.deepEqual([await textOf(one.cdp, "saved"), await run(one.cdp, () => document.querySelectorAll("#attempt .cmd-table").length)], ["Not measured", 0]);
  assert.deepEqual(await borrowedBy(one.cdp, PROJECT.olderJobs), []);
  await clean(one.cdp, one.problems, one.logged, one.requests);
});

test("a project's Saved has a cost only where a job was given a rate, and no other page speaks of money", async () => {
  for (const id of ["gitlab", "circleci", "bitbucket"]) {
    const { cdp } = await openProject(id);
    assert.deepEqual((await heardOf(cdp)).match(/\$|\bcosts?\b|\b(?:un)?priced\b/gi), null, id);
    assert.equal(await run(cdp, () => [...document.querySelectorAll("#pricing, #runs .c-cost, #f-unpriced")].filter((n) => n.getClientRects().length).length), 0, id);
  }
  const { rows } = PROJECT.buildkite;
  const { cdp, live, problems, logged, requests } = await openProject("buildkite");
  assert.equal(await microsOf(cdp, "#cost"), costMicros(rows));
  assert.ok(unpricedMs(rows) > 0 && costMicros(rows) > 0);
  const cells = (list) => list.map((r) => [[], isMeasured(r) && r.cost.priced_ms > 0 ? `${r.cost.usd_micros}` : null, null]);
  assert.deepEqual(await costsOf(cdp, "#rows td.c-cost"), cells(paged(rows.slice().sort(newest))));
  await setField(cdp, "#f-unpriced", true);
  const without = rows.filter((r) => r.comparison && r.cost.unpriced_ms > 0).sort(newest);
  assert.ok(without.length > 0 && without.length < rows.length);
  assert.deepEqual(await keysShown(cdp), paged(without).map((r) => r.key));
  await press(cdp, "#runs .sort[data-sort='cost']");
  await answered(cdp);
  const byCost = without.slice().sort((a, b) => b.cost.usd_micros - a.cost.usd_micros);
  assert.deepEqual(await costsOf(cdp, "#rows td.c-cost"), cells(paged(byCost)));
  assert.deepEqual(live.asked(), ["page=1&unpriced=1", "page=1&unpriced=1&sort=cost"]);
  assert.deepEqual(await borrowedBy(cdp, PROJECT.buildkite), []);
  await clean(cdp, problems, logged, requests, live.allowed);
});

test("a project's reader whose session ended goes back in the way they came, and signing out leaves nothing behind", async () => {
  const ended = async (cdp) => {
    await setField(cdp, "#f-source", "branch");
    return noticeOf(cdp);
  };
  const words = "The report with those filters could not be loaded: your session ended. What is shown is as it was.";
  const one = await openProject("buildkite", { reply: () => plain(401, "Unauthorized") });
  assert.deepEqual(await ended(one.cdp), { words, act: "Sign in again", href: PROVIDERS.buildkite.sign_in });
  // A project whose readers can sign in at more than one place has no single way in. Its own address offers them all.
  const closed = mirror({ ...FIXTURES.gitlab, mode: "private", rows: FIXTURES.gitlab.rows.map((r) => ({ ...r, mode: "private" })) });
  const many = await open(closed, ADDRESS.gitlab, DESKTOP, { answer: ({ url }) => (url.startsWith(`${ADDRESS.gitlab}/data.json?`) ? plain(401, "Unauthorized") : null) });
  assert.deepEqual(await ended(many.cdp), { words, act: "Sign in again", href: PROVIDERS.gitlab.path });
  const out = await openProject("buildkite", { answer: ({ url }) => (url === `${ORIGIN}/auth/logout` ? { status: 303, headers: { location: "/" }, body: "" } : null) });
  await press(out.cdp, "#signout");
  await until(out.cdp, () => /You are signed out/.test(document.getElementById("main").textContent));
  assert.deepEqual(await run(out.cdp, () => [document.querySelector("#main a").getAttribute("href"), document.getElementById("stoop-data"), document.getElementById("sections"), document.querySelectorAll("#rows tr").length]), [PROVIDERS.buildkite.sign_in, null, null, 0]);
  await clean(out.cdp, out.problems, out.logged, out.requests, [`${ORIGIN}/auth/logout`]);
});

test("what a project's job left out is said, never guessed, and what it named is only ever text", async () => {
  const { provider } = PROJECT.awkward;
  const { cdp, problems, logged, requests } = await openProject("awkward");
  const drawn = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("#rows tr.run")].map((tr) => [tr.dataset.key, {
    source: tr.querySelector(".c-source").textContent, result: tr.querySelector(".c-result").textContent, saved: tr.querySelector(".c-saved .num, .c-saved .na").textContent, own: tr.querySelector(".c-run > a").getAttribute("href"),
  }])));
  const of = (name) => drawn[AWKWARD[name].key];
  assert.deepEqual(["nameless", "wholeTag", "numberless", "hostile"].map((k) => of(k).source), ["Source not recorded", "Tag v9.1.0", "Merge request, number not reported", `MR !777${HOSTILE} · ${HOSTILE}`]);
  assert.deepEqual(["nameless", "noneSure", "running"].map((k) => of(k).result), ["Not reported", "Unknown", "Running"]);
  // A measured nothing is a figure. Nothing measured is not.
  assert.deepEqual(["nothingSaved", "unpaired", "noCommands", "nameless", "halfOlder"].map((k) => of(k).saved), ["0 s", "Not measured", "Not measured", "Not measured", "1 m 1 s"]);
  assert.equal(of("longKey").own, `${provider.path}/-/runs/98765432109876543210`, "a number past what a page can count keeps every digit");
  assert.deepEqual(await run(cdp, () => [window.__pwned ?? null, document.querySelectorAll("img[src='x'], main b b, main script").length]), [null, 0]);
  const opened = async (name) => {
    await press(cdp, `#rows tr.run[data-key="${AWKWARD[name].key}"] .toggle`);
    const words = await run(cdp, () => document.querySelector("tr.detail").textContent);
    await press(cdp, `#rows tr.run[data-key="${AWKWARD[name].key}"] .toggle`);
    return words;
  };
  // A commit no token signed is only what the job said, and a job that named none has none to link to.
  assert.match(await opened("claimed"), /Commit [0-9a-f]{7}, as a job named it/);
  assert.match(await opened("longKey"), /Commit [0-9a-f]{7}This pipeline as JSON/);
  assert.doesNotMatch(await opened("nameless"), /Commit [0-9a-f]/);
  assert.match(await opened("far"), /This pipeline has more commands than fit in the list\. Its own page lists them\./);
  await clean(cdp, problems, logged, requests);
  // The page of the run whose commands the list had no room for has them all.
  const far = await openRun("farRun");
  assert.equal(await run(far.cdp, () => document.querySelectorAll("#attempt-commands .cmd-table tbody tr").length), AWKWARD.far.totals.commands);
  await clean(far.cdp, far.problems, far.logged, far.requests);
  const hostile = await openRun("hostileRun");
  assert.deepEqual(await run(hostile.cdp, () => [window.__pwned ?? null, document.querySelectorAll("img[src='x'], main b b, main script").length]), [null, 0]);
  await clean(hostile.cdp, hostile.problems, hostile.logged, hostile.requests);
});

test("a project nothing has reported to says how it would, and draws nothing else", async () => {
  const { cdp, problems, logged, requests } = await openProject("noJobs");
  assert.equal(await scopeOf(cdp), "No job of this project has reported in the last 90 days.");
  assert.deepEqual(await run(cdp, () => ["figure", "compare", "tiles", "filters", "statement", "overview", "where", "trend", "worth", "ledger", "attempt", "sections"].filter((id) => document.getElementById(id)?.getClientRects().length)), []);
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#nothing a")].map((a) => a.origin)), ["https://stoop.build"]);
  assert.deepEqual(await borrowedBy(cdp, PROJECT.noJobs), []);
  await clean(cdp, problems, logged, requests);
  await shot(cdp, "project-empty");
});

test("a project's data outside the service's closed shape is refused, and neither kind of report takes the other's", async () => {
  const good = FIXTURES.buildkite;
  const at = good.rows.findIndex((r) => r.snapshot && r.cost.priced_ms > 0 && r.totals.skipped > 0);
  const refused = async (page, url, label) => {
    const { cdp, problems } = await open(page, url);
    assert.deepEqual(problems, [], label);
    assert.equal(await textOf(cdp, "main"), UNREADABLE, label);
  };
  const spoil = (body, fn) => {
    const copy = structuredClone(body);
    fn(copy, copy.rows[at]);
    return mirror(copy);
  };
  for (const [label, fn] of Object.entries({
    "a provider it does not know": (h) => { h.provider.id = "jenkins"; },
    "links to a page that is not on the web": (h) => { h.provider.commits = "javascript:alert(1)//"; },
    "a run's link that is not to the web": (_, r) => { r.url = "javascript:alert(1)"; },
    "a number that is not its key": (_, r) => { r.run.id += 1; },
    "an attempt": (_, r) => { r.run.attempt = 1; },
    "a commit named two ways": (_, r) => { r.run.head_sha = null; },
    "a job left unlaunched": (_, r) => { r.breakdown.jobs.not_launched = 1; r.totals.jobs += 1; r.totals.tracked += 1; },
    "time a planner saved": (_, r) => { r.savings.planner_ms = 1000; r.savings.post_launch_ms -= 1000; },
    "a published rate sheet": (_, r) => { r.cost.rates = "stoop-rates/2"; },
    "runner sizes": (_, r) => { r.breakdown.classes = []; },
    "a result it does not know": (_, r) => { r.facts.conclusion = "green"; },
    "a job's name": (_, r) => { r.facts.jobs.names = ["build"]; },
    "more jobs waiting than there are": (_, r) => { r.facts.jobs.pending = 99; },
    "a last look with nothing seen": (_, r) => { r.facts = null; },
    "more shared passes than stooped commands": (_, r) => { r.shared = r.totals.skipped + 1; },
    "less than nothing saved, by its jobs": (_, r) => { r.net_ms = -1; },
    "a reading of a badge": (h) => { h.summary.badge_snapshot = { reported_ms: 1 }; },
    "GitHub's schema": (h) => { h.schema = "stoop.hosted.history/2"; },
  })) await refused(spoil(good, fn), ADDRESS.buildkite, label);
  // The same report untouched is drawn, so each refusal above is the shape's.
  const { cdp } = await open(spoil(good, () => {}), ADDRESS.buildkite);
  assert.equal((await keysShown(cdp)).length, good.rows.length);
  // A page is of the address it was read at, and a run's page is of that run.
  await refused(pages.gitlab, ADDRESS.circleci, "another project's address");
  await refused(pages.gitlabRun, projectAt(PROJECT.gitlab, PROJECTS.gitlab[0]), "another pipeline's address");
  // GitHub's own reports still take a run only with its number, its attempt, its workflow and its commit.
  for (const [label, fn] of Object.entries({
    "no attempt": (h) => { h.rows[0].run.attempt = null; }, "no number": (h) => { h.rows[0].run.id = null; }, "no workflow": (h) => { h.rows[0].run.workflow_id = null; }, "no commit": (h) => { h.rows[0].run.head_sha = null; },
    "a project's run": (h) => { h.rows[0] = PROJECTS.circleci[0]; }, "a project's schema": (h) => { h.schema = "stoop.project.history/2"; },
  })) await refused(spoil(report(ALL), fn), HISTORY, `GitHub: ${label}`);
});

test("a saved copy of a project's page reads as it did, and leads to no page it cannot name", async () => {
  for (const name of ["gitlab", "gitlabRun"]) {
    const { cdp, problems, logged, requests } = await open(pages[name], `${ORIGIN}/saved/report.html`);
    assert.equal(await msOf(cdp, "#saved"), name === "gitlab" ? realized(PROJECTS.gitlab) : LATEST.gitlab.savings.realized_ms);
    const own = await run(cdp, () => [...document.querySelectorAll("#main a[href]")].filter((a) => a.getClientRects().length && a.origin === location.origin && !a.getAttribute("href").startsWith("#")).map((a) => a.getAttribute("href")));
    assert.deepEqual(own, [], name);
    assert.deepEqual(await strays(cdp, PROJECT.gitlab), [], name);
    await clean(cdp, problems, logged, requests);
  }
});

for (const [name, view, dark, wide] of [
  ["desktop", DESKTOP, false], ["desktop-dark", DESKTOP, true], ["tablet-wide-faces", { width: 900, height: 900, mobile: false }, false, true], ["mobile", MOBILE, false], ["mobile-dark-wide-faces", MOBILE, true, true],
  ["small", SMALL, false], ["small-wide-faces", SMALL, false, true],
]) {
  test(`a project's pages keep everything inside the screen and readable on the ${name} layout`, async () => {
    // The longest address, the one with a cost, the names no one would choose, and the source known by its IDs.
    for (const id of ["gitlab", "buildkite", "awkward", "idsOnly"]) {
      const { cdp, problems, logged, requests } = await openProject(id, { view, dark });
      if (wide) await wideFaces(cdp);
      const { key } = id === "awkward" ? AWKWARD.hostile : PROJECT[id].rows.slice().sort(newest)[0];
      await press(cdp, `#rows tr.run[data-key="${key}"] .toggle`);
      await readable(cdp, view, `${id}, with a run opened`);
      assert.deepEqual(await tangled(cdp), [], `${id}: a chart's words run into each other`);
      await clean(cdp, problems, logged, requests);
      await run(cdp, () => window.scrollTo(0, 0));
      await shot(cdp, `project-${id}-${name}`);
    }
    for (const id of ["gitlabRun", "circleciRun", "buildkiteRun", "hostileRun"]) {
      const { cdp, problems, logged, requests } = await openRun(id, view, { dark });
      if (wide) await wideFaces(cdp);
      await readable(cdp, view, id);
      await clean(cdp, problems, logged, requests);
      await shot(cdp, `project-${id}-${name}`);
    }
  });
}

