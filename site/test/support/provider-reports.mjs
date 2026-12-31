// Invented projects whose CI is not GitHub's, for the browser tests: what their jobs reported, and the rows and provider
// view the report service makes of that (projectProvider and foldProjectRun in collector/internal/hosted). Each run
// here starts as its jobs' own reports, and its row is added up from them, so no figure is written down twice.
// hosted-dashboard.browser.test.mjs has the Go service fold the same reports, and compares.
//
// Nothing here is real: no organization, project, person, run, commit or command.
import { createHash } from "node:crypto";

const hash = (text, n) => createHash("sha256").update(`invented ${text}`).digest("hex").slice(0, n);
const uuid = (text) => hash(text, 32).replace(/^(.{8})(.{4}).(.{3}).(.{3})(.{12})$/, "$1-$2-4$3-a$4-$5");
const NO_SHA = "0".repeat(40);
const sum = (list, key) => list.reduce((n, x) => n + x[key], 0);

// The same sequence whenever the tests run.
function random(seed) {
  let s = seed >>> 0;
  const next = () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
  return { next, between: (a, b) => a + Math.floor(next() * (b - a + 1)), pick: (list) => list[Math.floor(next() * list.length)] };
}

// One command a job gave to Stoop. took: how long it runs in full. untimed: a skip whose pass holds no duration.
export const command = (name, decision, took, { lookup = 120, early = 0.3, untimed = false } = {}) => {
  const ran = decision === "run" ? took : decision === "early" ? Math.floor(took * early) : 0;
  return {
    cmd: hash(`command ${name}`, 32), decision, ms: decision === "skip" ? null : ran, lookup_ms: lookup, prior_ms: decision === "run" || untimed ? null : took,
    ...(untimed ? {} : { without_ms: took, with_ms: ran }),
  };
};

// One job's latest report, under the names JobRecord gives its fields. old: from a Stoop that sends counts and its own
// saving, and no start, timings or commands. listed: the job published its commands. shared: how many of its skips
// used a pass another CI job recorded. rate: millionths of a dollar a minute, when the job was given one.
export function job(name, commands, { start, end, old = false, listed = true, shared = 0, failed = 0, rate = null, facts = null, ref = {}, reported = false } = {}) {
  const paired = commands.filter((c) => Object.hasOwn(c, "without_ms"));
  const skips = commands.filter((c) => c.decision === "skip");
  const totals = {
    commands: commands.length, skipped: skips.length, skipped_shared: Math.min(shared, skips.length), exited_early: commands.filter((c) => c.decision === "early").length,
    ran: commands.filter((c) => c.decision === "run").length, failed, lookup_ms: sum(commands, "lookup_ms"), command_ms: commands.reduce((n, c) => n + (c.ms ?? 0), 0),
    // The job's own figure: the recorded time of each skip, less what reusing it took, and never less than nothing.
    saved_ms: skips.reduce((n, c) => n + Math.max(0, (c.prior_ms ?? 0) - c.lookup_ms), 0),
  };
  return {
    ID: hash(`report ${name}`, 20), Job: name, SHA: ref.sha ?? NO_SHA, Ref: ref.name ?? "", RefKind: old ? "" : ref.kind ?? "other", PR: old ? null : ref.change ?? null,
    Reported: reported, StartedAt: old ? 0 : start, UpdatedAt: end, Totals: totals,
    Comparison: old ? null : { without_ms: sum(paired, "without_ms"), with_ms: sum(paired, "with_ms"), matched: paired.length, unmatched: commands.length - paired.length },
    Rate: old ? null : rate, Facts: facts, Listed: listed && !old, Commands: listed && !old ? commands : null,
  };
}

// The row of one run, as foldProjectRun adds it up from the jobs, the latest report first, and as the page's own route
// finishes it: the link, the name and the result its provider gives, and the commands. far: the list does not carry
// them, so only the run's own page does.
export function rowOf({ key, mode = "public", jobs, url = null, workflow = null, facts, far = false }) {
  const list = jobs.slice().sort((a, b) => b.UpdatedAt - a.UpdatedAt).map((j) => ({ ...j, Run: key }));
  const named = list.find((j) => j.Ref !== "");
  const kind = list.find((j) => j.RefKind !== "");
  const signed = list.find((j) => j.SHA !== NO_SHA && !j.Reported) ?? list.find((j) => j.SHA !== NO_SHA);
  const timed = list.filter((j) => j.Comparison);
  const saved = (j) => j.Comparison.without_ms - j.Comparison.with_ms;
  const t = (field) => list.reduce((n, j) => n + j.Totals[field], 0);
  const old = list.filter((j) => !j.Comparison).reduce((n, j) => n + j.Totals.commands, 0);
  const c = (field) => timed.reduce((n, j) => n + j.Comparison[field], 0);
  const comparison = timed.length ? { without_ms: c("without_ms"), with_ms: c("with_ms"), matched: c("matched"), unmatched: c("unmatched") + old } : null;
  const realized = comparison ? comparison.without_ms - comparison.with_ms : 0;
  const priced = timed.filter((j) => j.Rate !== null);
  const outcome = ({ Totals: x }) => (x.commands === 0 || x.failed > 0 ? "other" : x.skipped === x.commands ? "stooped" : x.skipped + x.exited_early === 0 ? "full" : "mixed");
  const outcomes = { full: 0, stooped: 0, mixed: 0, not_launched: 0, other: 0 };
  for (const j of list) outcomes[outcome(j)] += 1;
  const commands = list.flatMap((j) => j.Commands ?? []);
  const seen = list.find((j) => j.Facts !== null)?.Facts ?? null;
  const branch = named?.Ref ?? null;
  const row = {
    v: 2, mode,
    run: {
      id: /^[1-9][0-9]*$/.test(key) && Number.isSafeInteger(Number(key)) ? Number(key) : null, attempt: null, workflow_id: null, head_sha: signed?.SHA ?? null, event: "other",
      // A job too old to say what it ran for may still name its ref in full.
      ref_kind: kind?.RefKind ?? (branch?.startsWith("refs/heads/") ? "branch" : branch?.startsWith("refs/tags/") ? "tag" : "other"),
      pr_number: kind?.PR ?? null, started_at: Math.min(...list.map((j) => (j.Comparison ? j.StartedAt : j.UpdatedAt))), updated_at: list[0].UpdatedAt, conclusion: "other",
    },
    totals: {
      jobs: list.length, tracked: list.length, partial: 0, unavailable: 0, untracked: 0, not_run: 0, pending: 0, commands: t("commands"), skipped: t("skipped"),
      ran: t("commands") - t("skipped") - t("exited_early"), exited_early: t("exited_early"), failed: t("failed"), command_ms: t("command_ms"), lookup_ms: t("lookup_ms"), runner_ms: 0,
    },
    savings: { realized_ms: realized, planner_ms: 0, post_launch_ms: realized, projected_ms: 0, overlap_commands: 0, unknown: comparison?.unmatched ?? 0, unverified: 0, conflicts: 0 },
    commands: far || !commands.length ? null : commands, truncated: false,
    cost: {
      rates: "job-rates/1", usd_micros: priced.reduce((n, j) => n + Number((BigInt(saved(j)) * BigInt(j.Rate)) / 60000n), 0), priced_ms: priced.reduce((n, j) => n + saved(j), 0),
      unpriced_ms: timed.filter((j) => j.Rate === null).reduce((n, j) => n + saved(j), 0), projected_usd_micros: 0, projected_priced_ms: 0, projected_unpriced_ms: 0,
    },
    ...(comparison ? { comparison } : {}), breakdown: { jobs: outcomes },
    branch, workflow, key, url, commit: signed?.SHA ?? null, commit_reported: Boolean(signed?.Reported),
    detail: far ? "page" : !commands.length ? "none" : commands.length === t("commands") ? "all" : "some",
    facts: facts === undefined ? seen : facts, snapshot: facts === undefined && seen !== null, shared: t("skipped_shared"), net_ms: t("saved_ms"),
  };
  JOBS.set(row, list);
  return row;
}
const JOBS = new WeakMap();
// The reports a row was added up from, for the Go service to fold itself.
export const reportsOf = (row) => JOBS.get(row);
// A run as its own page has it: every command its jobs published, and what its provider says of all its jobs.
export function pageOf(row, jobs = row.facts?.jobs ?? null) {
  const commands = reportsOf(row).flatMap((j) => j.Commands ?? []);
  const page = {
    ...row, commands: commands.length ? commands : null, detail: !commands.length ? "none" : commands.length === row.totals.commands ? "all" : "some",
    facts: row.facts && { ...row.facts, jobs },
  };
  JOBS.set(page, reportsOf(row));
  return page;
}

// ---------- the four providers, as the service names them
const view = (o) => ({ change: "pull request", mark: "#", sign_in: "", home: null, changes: null, commits: null, ...o });
const github = (repo) => ({ home: `https://github.com/${repo}`, changes: `https://github.com/${repo}/pull/`, commits: `https://github.com/${repo}/commit/` });
const signIn = (at, path) => `${at}return=${encodeURIComponent(path)}`;

const SHOP = "gitlab.com/example-group/platform/storefront";
const WIDGETS = `/-/circleci/${uuid("circle org")}/${uuid("circle project")}/github.com/example/widgets`;
const ATLAS = `/-/buildkite/${uuid("kite org")}/${uuid("kite pipeline")}`;
const LEDGER = `/-/bitbucket/${uuid("bucket workspace")}/${uuid("bucket repository")}`;
// A Bitbucket token signs a repository's IDs and not its name, so its public report has no other name to show and no
// address to link to.
export const UNNAMED_SOURCE = `bitbucket.org/{${uuid("bucket workspace")}}/{${uuid("bucket repository")}}`;
export const PROVIDERS = {
  gitlab: view({
    id: "gitlab", name: "GitLab", run: "pipeline", change: "merge request", mark: "!", path: `/-/gitlab/${SHOP}`,
    home: `https://${SHOP}`, changes: `https://${SHOP}/-/merge_requests/`, commits: `https://${SHOP}/-/commit/`,
  }),
  circleci: view({ id: "circleci", name: "CircleCI", run: "workflow", path: WIDGETS, ...github("example/widgets") }),
  buildkite: view({ id: "buildkite", name: "Buildkite", run: "build", path: ATLAS, sign_in: signIn("/auth/login?", ATLAS), ...github("example/atlas") }),
  bitbucket: view({
    id: "bitbucket", name: "Bitbucket Pipelines", run: "pipeline", path: LEDGER,
    home: "https://bitbucket.org/example/ledger", changes: "https://bitbucket.org/example/ledger/pull-requests/", commits: "https://bitbucket.org/example/ledger/commits/",
  }),
};
export const SOURCES = { gitlab: SHOP, circleci: "github.com/example/widgets", buildkite: "github.com/example/atlas", bitbucket: "bitbucket.org/example/ledger" };

// ---------- their histories
const DAY = 86400;
const WORK = ["feature/basket-totals", "fix/slow-search", "chore/bump-lockfile", "feature/gift-notes", "docs/setup", "fix/currency-rounding", "feature/size-guide", "perf/image-cache"];
const STEPS = ["compile", "unit", "lint", "types", "format", "integration", "contract", "bundle"];

// A project's runs, a few a day, the newest last. Each has between two and five jobs. reuse: how likely a command is to
// be skipped, which is most of them on a change's later runs. given: what this provider adds to a run (its key, link,
// result and names), and what its jobs were told (a rate).
function history(name, { days, end, reuse, given }) {
  const r = random(parseInt(hash(name, 7), 16));
  const rows = [];
  for (let day = days - 1; day >= 0; day -= 1) {
    const runs = day % 7 === 5 ? 0 : r.between(1, 2);
    for (let n = 0; n < runs; n += 1) {
      const i = rows.length;
      const start = Math.floor(end / DAY - day) * DAY + 3600 * (8 + 5 * n) + r.between(0, 7200);
      const draw = r.next();
      const kind = draw < 0.58 ? "pull_request" : draw < 0.72 ? "merge_queue" : draw < 0.95 ? "branch" : "tag";
      const work = r.pick(WORK);
      const change = 200 + r.between(0, 14);
      // warm: most of its commands were already proved by an earlier run.
      const warm = r.next() < 0.7;
      const ref = {
        kind, sha: hash(`commit ${name} ${i}`, 40), change: kind === "pull_request" || kind === "merge_queue" ? change : null,
        name: { pull_request: work, merge_queue: work, branch: "main", tag: `v2.${Math.floor(i / 8)}.0` }[kind],
      };
      const o = given(i, { start, ref, r });
      const broken = r.next() < 0.1;
      const jobs = ["build", "test", "checks", "e2e", "package"].slice(0, r.between(2, 5)).map((job_, j) => {
        const size = r.between(2, 5);
        const commands = Array.from({ length: size }, (_, k) => {
          const step = STEPS[(j * 3 + k) % STEPS.length];
          const took = r.between(9, 95) * 1000 + r.between(0, 999);
          const luck = r.next();
          const decision = luck < (warm ? reuse : reuse / 4) ? "skip" : luck > 0.985 ? "early" : "run";
          return command(`${name} ${job_} ${step}`, decision, took, { lookup: r.between(60, 900), untimed: decision === "skip" && r.next() < 0.02 });
        });
        const skips = commands.filter((c) => c.decision === "skip").length;
        return job(`${name} ${i} ${job_}`, commands, {
          start: start + 20 * j, end: start + 90 * (j + 1) + r.between(5, 60), ref: o.ref ?? ref, shared: Math.floor(skips * 0.6), failed: broken && j === 1 && skips < size ? 1 : 0,
          ...o.job?.(j),
        });
      });
      rows.push(rowOf({ ...o.row, jobs }));
    }
  }
  return rows;
}
const outcome = (i) => (i % 11 === 6 ? "failure" : i % 23 === 9 ? "cancelled" : "success");

// A CircleCI project whose jobs all run a Stoop that sends no timings, one build a day. Some name their branch by its
// whole ref, and one names neither a branch nor a commit.
export function olderJobs(end) {
  return Array.from({ length: 6 }, (_, i) => {
    const start = end - DAY * (6 - i) - 3000;
    const ref = i === 3 ? {} : { name: i % 2 ? "refs/heads/main" : "feature/size-guide", sha: hash(`older commit ${i}`, 40) };
    const jobs = [0, 1].map((j) => job(`older ${i} ${j}`, [command(`older a${j}`, "skip", 42000), command(`older b${j}`, i % 2 ? "run" : "skip", 31000)], { start, end: start + 200 + j, old: true, ref }));
    return rowOf({ key: uuid(`older workflow ${i}`), jobs, facts: null });
  });
}

// Runs of a GitLab project that each leave something out, or hold something a page could trip on. label: a name as
// hostile as a branch or a pipeline can carry. Each is held under what it is here for.
export function awkward(end, label) {
  const made = {};
  let at = end - 20 * 3600;
  const add = (name, jobs, row = {}) => {
    at += 3600;
    made[name] = rowOf({ key: String(3100000000 + Object.keys(made).length), facts: null, jobs: jobs.map((make, j) => make(`${name} ${j}`, at, at + 300 + j)), ...row });
  };
  const steps = [command("awkward a", "skip", 61000), command("awkward b", "run", 24000)];
  const one = (options = {}, commands = steps) => (name, start, finish) => job(name, commands, { start, end: finish, ref: { kind: "branch", name: "main", sha: hash(`awkward ${name}`, 40) }, ...options });
  // Nothing said of where it came from, by an older Stoop.
  add("nameless", [one({ old: true, ref: {} })]);
  add("wholeTag", [one({ old: true, ref: { name: "refs/tags/v9.1.0", sha: hash("awkward tag", 40) } })]);
  add("hostile", [one({ ref: { kind: "pull_request", change: 777, name: label, sha: hash("awkward hostile", 40) } })], { workflow: label });
  add("numberless", [one({ ref: { kind: "pull_request", name: "feature/no-number", sha: hash("awkward numberless", 40) } })]);
  // A commit no token signed, so it is only what the job said.
  add("claimed", [one({ reported: true })]);
  // A key too long to be a number here.
  add("longKey", [one()], { key: "98765432109876543210" });
  // One job that sends timings beside one that does not.
  add("halfOlder", [one(), one({ old: true })]);
  // Commands the list has no room for, and commands only one of two jobs published.
  add("far", [one()], { far: true });
  add("someListed", [one(), one({ listed: false })]);
  add("unlisted", [one({ listed: false })]);
  add("noCommands", [one({}, [])]);
  add("nothingSaved", [one({}, [command("awkward b", "run", 24000)])]);
  add("unpaired", [one({}, [command("awkward c", "skip", 9000, { untimed: true })])]);
  add("noneSure", [one()], { facts: { conclusion: "other", jobs: null } });
  add("running", [one()], { facts: { conclusion: "running", jobs: null } });
  return made;
}

// end: the service's clock. Each history reaches back from it.
export function projects(end) {
  const gitlab = history("storefront", {
    days: 44, end, reuse: 0.72,
    given: (i) => ({
      row: { key: String(2190004410 + i * 37), url: `https://${SHOP}/-/pipelines/${2190004410 + i * 37}`, workflow: i % 3 ? null : "Checks and deploy", facts: i < 3 ? null : { conclusion: outcome(i), jobs: null } },
    }),
  });
  const circleci = history("widgets", {
    days: 26, end, reuse: 0.6,
    given: (i) => {
      const key = uuid(`circle workflow ${i}`);
      return { row: { key, url: `https://app.circleci.com/pipelines/workflows/${key}`, facts: null } };
    },
  });
  // A private project, whose jobs were given a rate and told to read Buildkite's own view of the build.
  const buildkite = history("atlas", {
    days: 21, end, reuse: 0.65,
    given: (i, { start }) => ({
      row: { key: String(1207 + i), mode: "private" },
      job: (j) => ({
        rate: j === 2 && i % 4 === 0 ? null : j === 1 ? 9600 : 4800,
        facts: j === 0 && i % 5 !== 4 ? { conclusion: i % 6 === 5 ? "failure" : "running", jobs: { total: 9, not_run: 2, pending: 3, failed: i % 6 === 5 ? 1 : 0, runner_ms: null, truncated: false } } : null,
        end: start + 400 - 60 * j,
      }),
    }),
  });
  const bitbucket = history("ledger", {
    days: 15, end, reuse: 0.55,
    given: (i, { ref }) => ({
      ref: ref.kind === "merge_queue" ? { ...ref, kind: "pull_request" } : ref,
      row: { key: uuid(`bucket pipeline ${i}`), url: `https://bitbucket.org/example/ledger/pipelines/results/${410 + i}`, facts: { conclusion: outcome(i + 4), jobs: null } },
    }),
  });
  return { gitlab, circleci, buildkite, bitbucket };
}
