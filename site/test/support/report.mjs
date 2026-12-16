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
  const counted = (commands) => totals({
    commands: commands.length,
    skipped: commands.filter((c) => c.decision === "skip").length,
    ran: commands.filter((c) => c.decision === "run").length,
    exited_early: commands.filter((c) => c.decision === "early").length,
    command_ms: commands.reduce((a, c) => a + (c.ms ?? 0), 0),
  });
  const set = (name, id, commands, over = {}) => ({ ...shift(byName.get(name), id), commands, totals: counted(commands), ...over });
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
      { ...shift(byName.get("test (4/6)"), 209), name: "test (5/6)", commands: [cmd(13, "skip")], totals: counted([cmd(13, "skip")]), coverage: "complete", version: "0.17.0" },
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
export const comparisonReport = () => ({ schema: "stoop.ci.report/1", repo: REPO, runs: [baselineRun(), comparisonRun()] });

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
        { id: 303, name: "lint", family: "lint", needs: ["build"], scope: null, version: null, conclusion: "success", started: null, completed: null, seconds: null, coverage: "bogus", totals: null, commands: [{ key: key(40), decision: "run", reason: null, ms: 500, source: null, lookup_ms: null, prior_ms: null, replay: null, shared: null, guard: null }], guards: {}, warnings: [] },
        { id: 0, name: "dropped", family: "x", needs: [], commands: [] },
        { id: 301, name: "duplicate", family: "build", needs: [], coverage: "complete", commands: [] },
      ],
      plan: { state: "unknown", entries: [], warnings: ["Planner receipts were truncated."] },
    }],
  };
}
