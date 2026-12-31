"use strict";
// stoop reports. The first answer arrives in the page's own JSON island: what all the kept run attempts add up to,
// one page of them, and the figure the repository's README badge shows. The service works out every total, filter,
// search, order and page. This script checks each answer against its closed shape, holds one answer at a time and
// draws it. A choice the reader makes asks the same path's data.json once, and the answer takes the place of what was
// drawn, all but the badge's figure, which stays as the page opened with it. Everything is drawn with DOM and SVG
// nodes, never markup strings. The page's fragment ("#ledger?source=merge_queue&page=2") holds the section in view
// and the choice, so a drilldown or a page of runs is a link the browser's Back button undoes. The fragment never
// leaves the browser, and a search goes to the service in a header, never in an address.
//
// A project whose jobs report from another CI provider gets this same page, over the same totals. What it is called
// there, and where its links lead, comes with the data (project, below). Whatever that provider cannot tell the page
// is said to be unknown, and nothing only GitHub has is drawn for it.
(() => {
  // One run attempt's own page, and the report of a whole repository.
  const RUN_SCHEMA = "stoop.hosted.history/1";
  const REPORT_SCHEMA = "stoop.hosted.history/2";
  // The same two for a project outside GitHub (projectRunPage and projectReport in collector/internal/hosted).
  const PROJECT_RUN_SCHEMA = "stoop.project.run/1";
  const PROJECT_REPORT_SCHEMA = "stoop.project.history/2";
  // The service's own page size, and the most lines it sends of a breakdown (collector/internal/hosted/rollup.go).
  const PAGE_SIZE = 20;
  const TOP = 8;
  const MAX_MS = 4320000000000;
  const MAX_COUNT = 1000000;
  const MAX_ID = Number.MAX_SAFE_INTEGER;
  const HOUR_MS = 3600000;
  const MINUTE_MS = 60000;
  const DAY = 86400;
  // The README badge counts the 30 UTC dates that end today (computeBadge in collector/internal/totals).
  // The 30-day figure here uses those dates, applied to the day each attempt started.
  const WINDOW_DAYS = 30;
  const SVGNS = "http://www.w3.org/2000/svg";
  const EVENTS = ["push", "pull_request", "pull_request_target", "merge_group", "schedule", "workflow_dispatch", "other"];
  const REFS = ["pull_request", "merge_queue", "branch", "tag", "other"];
  const CONCLUSIONS = ["success", "failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", "other"];
  const DECISIONS = ["run", "skip", "early", "unknown"];
  const ROW_KEYS = ["v", "mode", "run", "totals", "savings", "commands", "truncated", "branch", "workflow"];
  // Version 2 records add the runner cost the reporter estimated on the runner, from each job's own
  // runner and the published rates (src/report/price.rs).
  const ROW_KEYS_V2 = [...ROW_KEYS, "cost"];
  const COST_KEYS = ["rates", "usd_micros", "priced_ms", "unpriced_ms", "projected_usd_micros", "projected_priced_ms", "projected_unpriced_ms"];
  // Version 2 records may also carry Full (without_ms) and Ran (with_ms) command work, summed over the
  // commands that have both timings, and each published command may carry its own pair.
  const COMPARE_KEYS = ["without_ms", "with_ms", "matched", "unmatched"];
  const PAIR_KEYS = ["without_ms", "with_ms"];
  // Version 2 records may also say what became of the run's jobs, and which runner size and published rate priced
  // each part of its Saved (breakdown). A record without one was published before either was recorded.
  const OUTCOMES = ["full", "mixed", "stooped", "not_launched", "other"];
  const CLASS_KEYS = ["class", "usd_micros_per_minute", "realized_ms", "usd_micros"];
  const BREAKDOWN_RATES = "stoop-rates/2";
  // A project's jobs are priced only at a rate they were given, never from a sheet of published ones, and at most at
  // ten dollars a minute: 167 millionths of a dollar for each millisecond.
  const JOB_RATES = "job-rates/1";
  const MAX_JOB_RATE = 167;
  // Version 2 records may also carry the README badge as the CI job that published them read it
  // (badge_snapshot), in the service's closed shape (collector/internal/hosted/schema.go): when it was read, in
  // Unix seconds up to the last second of the year 9999; how many CI jobs it counted, at least one; and its
  // signed figure in milliseconds. Each is a whole number in the safe range. Its own section below shows it.
  const SNAPSHOT_KEYS = ["as_of", "jobs", "net_saved_ms"];
  const MAX_AS_OF = 253402300799;
  const RATES = /^stoop-rates\/[1-9][0-9]{0,5}$/;
  const RUN_KEYS = ["id", "attempt", "workflow_id", "head_sha", "event", "ref_kind", "pr_number", "started_at", "updated_at", "conclusion"];
  const COUNTS = ["tracked", "partial", "unavailable", "untracked", "not_run", "pending", "commands", "skipped", "ran", "exited_early", "failed"];
  const TIMES = ["command_ms", "lookup_ms", "runner_ms"];
  const TOTAL_KEYS = ["jobs", ...COUNTS, ...TIMES];
  const SAVING_TIMES = ["realized_ms", "planner_ms", "post_launch_ms", "projected_ms"];
  const SAVING_COUNTS = ["overlap_commands", "unknown", "unverified", "conflicts"];
  const COMMAND_KEYS = ["cmd", "decision", "ms", "lookup_ms", "prior_ms"];
  // What a set of run attempts adds up to, one line of a breakdown, and the report around them, as the service
  // totals them (reportTotals, reportGroup, reportSummary and reportView in collector/internal/hosted).
  const SUM_NUMBERS = [...TOTAL_KEYS, "runs", "realized", "planner", "post", "projected", "overlap", "unknown", "unverified", "conflicts",
    "usd", "priced", "unpriced", "pusd", "ppriced", "punpriced", "gappy", "unpricedRuns", "dark", "attention", "without", "with", "matched", "unmatched",
    "measured", "unpairedRuns", "left", "jobs_recorded", "legacy_priced_ms", "legacy_usd_micros"];
  const SUM_KEYS = [...SUM_NUMBERS, "first", "last", "outcomes", "classes"];
  // With Namespace time in it, a total also says what that time comes to at overage rates (reportOverage), and a line
  // of a breakdown how much more its own does. An older service sends neither, and the page then shows neither.
  const OVERAGE_KEYS = ["added", "classes"];
  const GROUP_NUMBERS = ["runs", "realized", "planner", "projected", "unknown", "last", "queue", "usd", "priced", "measured"];
  const SUMMARY_KEYS = ["today", "kept", "labeled", "sources", "workflows", "all", "last30", "days", "by_source", "by_workflow", "by_pr", "by_branch", "group_counts", "badge_snapshot"];
  // The page itself, and never an answer to a question, may also say what its badge_snapshot is: true when Stoop
  // Metrics gave the README badge's current figure as the page opened, with null for no reported job, and false when it
  // did not, so the reading is the newest one a CI report published. An older service says neither.
  const LIVE_KEY = "badge_live";
  const REPORT_KEYS = ["schema", "repo", "mode", "rows", "page", "pages", "query", "summary", "unlabeled"];
  // What a reader can choose: the service's own query, and which page of its answer.
  const QUERY_KEYS = ["source", "workflow", "q", "gaps", "unpriced", "sort", "dir"];
  const CHOICE_KEYS = [...QUERY_KEYS, "page"];
  const FILTER_KEYS = ["source", "workflow", "q", "gaps", "interrupted", "unpriced"];
  const SORTS = ["started", "cost", "saved"];
  const MAX_SEARCH = 200;
  // What comes with a project's data: its provider's words and addresses (providerView), and beside each run's record
  // the provider's own key for it, its links, what the provider said of it, and what its jobs counted themselves
  // (projectRow). A detail says which of a run's commands are listed: none were published, all, some, or on its page.
  const PROVIDERS = ["gitlab", "circleci", "buildkite", "bitbucket"];
  const PROVIDER_KEYS = ["id", "name", "run", "change", "mark", "path", "sign_in", "home", "changes", "commits"];
  const PROJECT_ROW_KEYS = ["key", "url", "commit", "commit_reported", "detail", "facts", "snapshot", "shared", "net_ms"];
  const DETAILS = ["none", "all", "some", "page"];
  const FACT_KEYS = ["total", "not_run", "pending", "failed", "runner_ms", "truncated"];
  const SOURCE = /^[^\s/<>"'&]+(?:\/[^\s/<>"'&]+)+$/;
  const WORD = /^[A-Za-z][A-Za-z ]{0,39}$/;
  const RUN_KEY = /^[A-Za-z0-9-]{1,64}$/;
  const REPO = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
  const SHA = /^[0-9a-f]{40}$/;
  const DIGEST = /^[0-9a-f]{32}$/;
  // The page's own path: owner and repository, behind "/github" (in any case) when the owner's name is
  // one the service keeps for itself, then a run attempt for a run page.
  const PAGE = /^(\/[Gg][Ii][Tt][Hh][Uu][Bb])?\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/runs\/([0-9]+)\/attempts\/([0-9]+))?$/;
  // A project's path, and one run's own page under it. No name in the path starts with a dash, so it ends at "/-/".
  const PROJECT_PAGE = /^(\/-\/[a-z]+\/.+?)(?:\/-\/runs\/([A-Za-z0-9-]+))?$/;
  // Energy and carbon come from two averages, never from a measurement or the reader. The sources are
  // cited without a scheme, since the script names no outside address:
  // - GitHub's standard private Linux runner has 2 vCPUs
  //   (docs.github.com/en/actions/reference/runners/github-hosted-runners).
  // - Cloud Carbon Footprint's Azure averages are 0.78 W per vCPU at the least and 3.76 W at the most, with
  //   a PUE of 1.185 (www.cloudcarbonfootprint.org/docs/methodology/). At an illustrative half load that is
  //   2 × (0.78 + 0.5 × (3.76 − 0.78)) × 1.185 = 5.38 W, so 5.4 W: compute only, with no memory figure
  //   added, so nothing is counted twice.
  // - The grid is Ember's 2025 world lifecycle intensity of electricity, 458.29 g CO2e per kWh, as
  //   published by Our World in Data (ourworldindata.org/grapher/carbon-intensity-electricity), so 460.
  // - A mile is the US EPA's typical passenger vehicle, about 400 g of CO2 from its tailpipe
  //   (www.epa.gov/greenvehicles/greenhouse-gas-emissions-typical-passenger-vehicle).
  const ENERGY_W = 5.4;
  const GRID_G = 460;
  const CAR_G = 400;
  // The runner sizes with a published rate, named as the reporter names them (src/report/price.rs), each with its
  // rate for a private repository in millionths of a dollar a minute. They name a size, and check that a record's own
  // amounts follow the sheet it says it was priced on. Namespace has two rates: rate is the prepaid one, which records
  // are published at, and overage is what a minute costs past the ones a plan includes (overageV2 in
  // collector/internal/hosted/schema.go).
  const RUNNERS = {
    "github-linux-arm64": { name: "GitHub-hosted Linux arm64", rate: 5000 },
    "github-linux-slim": { name: "GitHub-hosted Linux slim", rate: 2000 },
    "github-linux-x64": { name: "GitHub-hosted Linux x64", rate: 6000 },
    "github-macos": { name: "GitHub-hosted macOS", rate: 62000 },
    "github-windows-arm64": { name: "GitHub-hosted Windows arm64", rate: 10000 },
    "github-windows-x64": { name: "GitHub-hosted Windows x64", rate: 10000 },
    "namespace-linux-amd64-2x4": { name: "Namespace Linux amd64 2x4", size: "2 vCPU, 4 GB", rate: 2000, overage: 3000 },
    "namespace-linux-amd64-4x8": { name: "Namespace Linux amd64 4x8", size: "4 vCPU, 8 GB", rate: 4000, overage: 6000 },
    "namespace-linux-amd64-8x16": { name: "Namespace Linux amd64 8x16", size: "8 vCPU, 16 GB", rate: 8000, overage: 12000 },
  };

  const EVENT_TEXT = {
    push: "Push", pull_request: "Pull request", pull_request_target: "Pull request target", merge_group: "Merge group",
    schedule: "Schedule", workflow_dispatch: "Manual dispatch", other: "Other event",
  };
  // GitHub's own conclusions keep GitHub's words: "skipped" here is a run GitHub skipped, never a Stoop decision.
  const RESULT_TEXT = {
    success: "Succeeded", failure: "Failed", cancelled: "Cancelled", timed_out: "Timed out", skipped: "Run skipped",
    neutral: "Neutral", action_required: "Action required", startup_failure: "Startup failure", other: "Other",
  };
  const DECISION_TEXT = { run: "Ran", skip: "Stooped", early: "Exited early", unknown: "Unknown" };
  // What became of a job, in the order every bar, chart and key names it: work that ran at the base, then what
  // Stoop left out, then the rest.
  const OUTCOME_TEXT = { full: "Ran in full", mixed: "Mixed", stooped: "Stooped", not_launched: "Not launched", other: "Other" };
  const OUTCOME_SAID = { full: "ran in full", mixed: "mixed", stooped: "stooped", not_launched: "not launched", other: "other" };
  const SOURCES = [
    ["all", "All sources"], ["pull_request", "Pull requests"], ["merge_queue", "Merge queue"],
    ["branch", "Branches"], ["tag", "Tags"], ["other", "Other"],
  ];
  // The service puts a run with nothing measured, or nothing priced, below every other, so the least first begins there.
  // Where Namespace time is priced at both rates, the overage amount is the one it orders by.
  const COST_ORDER = {
    "cost desc": "highest estimated cost at overage rates first", "cost asc": "lowest estimated cost at overage rates first, after runs with none",
  };
  const ORDER_TEXT = {
    "started desc": "newest first", "started asc": "oldest first",
    "cost desc": "highest estimated cost first", "cost asc": "lowest estimated cost first, after runs with none",
    "saved desc": "most saved first", "saved asc": "least saved first, after runs not measured",
  };
  const REPORT_SECTIONS = [["overview", "Overview"], ["where", "Where"], ["trend", "Over time"], ["ledger", "Runs"], ["pricing", "Cost"], ["worth", "Energy"], ["method", "How it's counted"]];
  const SINGLE_SECTIONS = [["attempt-summary", "Summary"], ["attempt-jobs", "Jobs and commands"], ["attempt-commands", "Command timing"], ["pricing", "Cost"], ["method", "How it's counted"]];

  // Whose CI the report is of, outside GitHub: the provider view its data came with, and null for a GitHub repository.
  // It is set once, as the data is read, and the checks below hold each kind of report to its own rules.
  let project = null;

  // ---------- the record shape ----------
  const isInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
  const isObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  const exactly = (o, keys) => isObject(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
  // The same data, in whatever order its keys were written.
  const equal = (a, b) => (Array.isArray(a) ? Array.isArray(b) && a.length === b.length && a.every((v, i) => equal(v, b[i]))
    : isObject(a) ? exactly(b, Object.keys(a)) && Object.keys(a).every((k) => equal(a[k], b[k])) : a === b);
  const isLabel = (v) => v === null || (typeof v === "string" && v.length <= 4096);
  const isLink = (v) => v === null || (typeof v === "string" && v.length <= 4096 && /^https:\/\/[^/\s@]+\//.test(v));

  // The provider's own view of a project: which it is, its words for a run and a change, and where its links lead.
  // Its words are written into sentences and its addresses into links, so each has the one form the service gives it.
  const validProvider = (p) => exactly(p, PROVIDER_KEYS) && PROVIDERS.includes(p.id) && [p.name, p.run, p.change].every((w) => typeof w === "string" && WORD.test(w)) &&
    ["#", "!"].includes(p.mark) && typeof p.path === "string" && p.path.startsWith(`/-/${p.id}/`) && SOURCE.test(p.path.slice(1)) &&
    typeof p.sign_in === "string" && (p.sign_in === "" || /^\/[^/]/.test(p.sign_in)) && [p.home, p.changes, p.commits].every(isLink);
  // What the provider said of a run: how it stands, and its jobs, each counted once. The time is there only when it was
  // given. Pending jobs and ones that did not run are the provider's own, and no saving by Stoop.
  function validFacts(f) {
    if (f === null) return true;
    if (!exactly(f, ["conclusion", "jobs"]) || !(CONCLUSIONS.includes(f.conclusion) || f.conclusion === "running")) return false;
    const j = f.jobs;
    return j === null || (exactly(j, FACT_KEYS) && isInt(j.total, 0, MAX_COUNT) && ["not_run", "pending", "failed"].every((k) => isInt(j[k], 0, j.total)) &&
      j.not_run + j.pending + j.failed <= j.total && (j.runner_ms === null || isInt(j.runner_ms, 0, MAX_MS)) && typeof j.truncated === "boolean");
  }
  // What a project's row holds beside its record. The commands are listed exactly when its detail says so, and all of
  // them when it says all.
  function validProjectRow(r) {
    const listed = r.detail === "all" || r.detail === "some";
    return typeof r.key === "string" && RUN_KEY.test(r.key) && isLink(r.url) && (r.commit === null || (typeof r.commit === "string" && SHA.test(r.commit))) &&
      typeof r.commit_reported === "boolean" && DETAILS.includes(r.detail) && listed === Array.isArray(r.commands) &&
      (r.detail !== "all" || r.commands.length === r.totals.commands) && validFacts(r.facts) && typeof r.snapshot === "boolean" &&
      (!r.snapshot || (r.facts !== null && r.mode === "private")) && isInt(r.shared, 0, r.totals.skipped) && isInt(r.net_ms, 0, MAX_MS);
  }

  // A cost holds whole numbers that split each saved time into priced and not priced, with no more
  // than ten millionths of a dollar for each priced millisecond (60 cents a minute): a sanity bound.
  function validCost(c, s) {
    if (!exactly(c, COST_KEYS) || typeof c.rates !== "string" || !(project ? c.rates === JOB_RATES : RATES.test(c.rates))) return false;
    const most = project ? MAX_JOB_RATE : 10;
    if (![c.priced_ms, c.unpriced_ms, c.projected_priced_ms, c.projected_unpriced_ms].every((v) => isInt(v, 0, MAX_MS)) ||
      !isInt(c.usd_micros, 0, MAX_ID) || !isInt(c.projected_usd_micros, 0, MAX_ID)) return false;
    const fits = (usd, priced, unpriced, total) => priced + unpriced === total && (priced > 0 || usd === 0) && usd <= priced * most;
    return fits(c.usd_micros, c.priced_ms, c.unpriced_ms, s.realized_ms) && fits(c.projected_usd_micros, c.projected_priced_ms, c.projected_unpriced_ms, s.projected_ms);
  }

  // Full (without_ms) is the command work a run would have done in full; Ran (with_ms) is the work
  // that actually ran. Unpaired work is excluded from both sides, so a zero count holds zero on both;
  // Ran never exceeds Full, and Saved, the run's realized time, is exactly the difference.
  function validComparison(c, s) {
    return exactly(c, COMPARE_KEYS) && isInt(c.without_ms, 0, MAX_MS) && isInt(c.with_ms, 0, MAX_MS) &&
      isInt(c.matched, 0, MAX_COUNT) && isInt(c.unmatched, 0, MAX_COUNT) && (c.matched > 0 || (c.without_ms === 0 && c.with_ms === 0)) &&
      c.with_ms <= c.without_ms && s.realized_ms === c.without_ms - c.with_ms;
  }
  // One command's pair: a command that ran did the same work either way, a stooped one did none of it, and an
  // early exit did part of it.
  const validPair = (c) => (c.decision === "run" ? c.with_ms === c.without_ms : c.decision === "skip" ? c.with_ms === 0 : c.decision === "early" ? c.with_ms <= c.without_ms : false);
  // A reading is never null, never partial and never more than its three numbers.
  const validSnapshot = (b) => exactly(b, SNAPSHOT_KEYS) && isInt(b.as_of, 1, MAX_AS_OF) && isInt(b.jobs, 1, MAX_ID) && isInt(b.net_saved_ms, -MAX_ID, MAX_ID);

  // A breakdown, by the service's own rules (validateBreakdown in collector/internal/hosted/schema.go). Its jobs
  // fit the run's own job and command counts, an omission that also has a row at GitHub is counted once, and its
  // runner sizes are named once each, in order. Each amount is its time at its rate, rounded down to a millionth of
  // a dollar, and together they are the run's cost exactly.
  const atRate = (ms, rate) => Number((BigInt(ms) * BigInt(rate)) / 60000n);
  function validBreakdown(r) {
    const b = r.breakdown;
    const listed = isObject(b) && Object.hasOwn(b, "classes");
    if (!exactly(b, listed ? ["jobs", "classes"] : ["jobs"]) || r.cost.rates !== (project ? JOB_RATES : BREAKDOWN_RATES)) return false;
    const j = b.jobs;
    const t = r.totals;
    if (!exactly(j, OUTCOMES) || !OUTCOMES.every((k) => isInt(j[k], 0, k === "not_launched" ? MAX_COUNT : t.jobs))) return false;
    const judged = j.full + j.stooped + j.mixed;
    const both = t.jobs - judged - j.other;
    if (judged > t.tracked || j.full > t.ran || j.stooped + j.mixed > t.skipped + t.exited_early ||
      both < 0 || both > Math.min(t.not_run, j.not_launched) || (r.savings.planner_ms > 0 && j.not_launched === 0)) return false;
    // Outside GitHub nothing is left unlaunched by Stoop, and no job names a runner size.
    if (project) return !listed && j.not_launched === 0;
    const classes = listed ? b.classes : [];
    if (!Array.isArray(classes)) return false;
    let last = "";
    let ms = 0;
    let usd = 0;
    const github = new Set();
    for (const c of classes) {
      if (!exactly(c, CLASS_KEYS) || typeof c.class !== "string" || !Object.hasOwn(RUNNERS, c.class) || c.class <= last) return false;
      const hosted = c.class.startsWith("github-");
      const rate = hosted && c.usd_micros_per_minute === 0 ? 0 : RUNNERS[c.class].rate;
      if (c.usd_micros_per_minute !== rate || !isInt(c.realized_ms, 1, MAX_MS) || c.usd_micros !== atRate(c.realized_ms, rate)) return false;
      if (hosted) github.add(rate > 0);
      last = c.class;
      ms += c.realized_ms;
      usd += c.usd_micros;
    }
    // One run's GitHub-hosted runners share its repository's visibility, and a public report's are free.
    if (github.size > 1 || (r.mode === "public" && github.has(true))) return false;
    return ms === r.cost.priced_ms && usd === r.cost.usd_micros;
  }

  // What names a run. GitHub numbers the run, its attempt and its workflow, and always has the commit. Another provider
  // gives a run a key, which need not be a number or one this page can hold exactly, and nothing to number beside it.
  // So there each is null, but for a number that is the key itself, and the commit is the one its row names, if any.
  function validName(r) {
    const { id, attempt, workflow_id: workflow, head_sha: sha } = r.run;
    if (project) return attempt === null && workflow === null && sha === r.commit && (id === null || (isInt(id, 1, MAX_ID) && String(id) === r.key));
    return isInt(id, 1, MAX_ID) && isInt(attempt, 1, 10000) && isInt(workflow, 1, MAX_ID) && typeof sha === "string" && SHA.test(sha);
  }
  function validRow(r, mode) {
    const v2 = isObject(r) && r.v === 2;
    const compared = v2 && Object.hasOwn(r, "comparison");
    const broken = v2 && Object.hasOwn(r, "breakdown");
    const read = v2 && Object.hasOwn(r, "badge_snapshot");
    const keys = [...(v2 ? [...ROW_KEYS_V2, ...(compared ? ["comparison"] : []), ...(broken ? ["breakdown"] : []), ...(read ? ["badge_snapshot"] : [])] : ROW_KEYS),
      ...(project ? PROJECT_ROW_KEYS : [])];
    if (!exactly(r, keys) || (r.v !== 1 && !v2) || r.mode !== mode || typeof r.truncated !== "boolean" || !isLabel(r.branch) || !isLabel(r.workflow)) return false;
    const u = r.run;
    const t = r.totals;
    const s = r.savings;
    if (!exactly(u, RUN_KEYS) || !validName(r) || !EVENTS.includes(u.event) || !REFS.includes(u.ref_kind) ||
      !CONCLUSIONS.includes(u.conclusion) || !(u.pr_number === null || isInt(u.pr_number, 1, MAX_ID)) ||
      !isInt(u.started_at, 0, MAX_ID) || !isInt(u.updated_at, u.started_at, MAX_ID)) return false;
    if (!exactly(t, TOTAL_KEYS) || !isInt(t.jobs, 0, 10000) || !COUNTS.every((k) => isInt(t[k], 0, MAX_COUNT)) || !TIMES.every((k) => isInt(t[k], 0, MAX_MS))) return false;
    if (t.tracked + t.partial + t.unavailable + t.untracked + t.not_run + t.pending !== t.jobs ||
      t.skipped + t.ran + t.exited_early > t.commands || t.failed > t.commands) return false;
    if (!exactly(s, [...SAVING_TIMES, ...SAVING_COUNTS]) || !SAVING_TIMES.every((k) => isInt(s[k], 0, MAX_MS)) || !SAVING_COUNTS.every((k) => isInt(s[k], 0, MAX_COUNT))) return false;
    if (s.realized_ms !== s.planner_ms + s.post_launch_ms || (s.post_launch_ms > 0 && t.skipped + t.exited_early === 0)) return false;
    if (v2 && !validCost(r.cost, s)) return false;
    if (compared && !validComparison(r.comparison, s)) return false;
    if (broken && !validBreakdown(r)) return false;
    if (read && !validSnapshot(r.badge_snapshot)) return false;
    if (project && (!broken || read || s.planner_ms + s.projected_ms > 0 || !validProjectRow(r))) return false;
    if (r.commands === null) return !r.truncated;
    if (!Array.isArray(r.commands) || r.commands.length > 1024 || (r.truncated && r.commands.length !== 1024)) return false;
    // A command carries both timings of its pair or neither, and only in a version 2 record.
    return r.commands.every((c) => {
      const paired = v2 && Object.hasOwn(c, "without_ms");
      return exactly(c, paired ? [...COMMAND_KEYS, ...PAIR_KEYS] : COMMAND_KEYS) && typeof c.cmd === "string" && DIGEST.test(c.cmd) && DECISIONS.includes(c.decision) &&
        [c.ms, c.lookup_ms, c.prior_ms].every((v) => v === null || isInt(v, 0, MAX_MS)) && (!paired || (PAIR_KEYS.every((k) => isInt(c[k], 0, MAX_MS)) && validPair(c)));
    });
  }

  // ---------- the report shape ----------
  const isSum = (v) => isInt(v, 0, MAX_ID);
  const isWorkflow = (w) => typeof w === "string" && (w === "all" || (/^[1-9][0-9]{0,15}$/.test(w) && Number(w) <= MAX_ID));
  const isQuery = (q) => SOURCES.some(([v]) => v === q.source) && isWorkflow(q.workflow) && typeof q.q === "string" && q.q.length <= 2 * MAX_SEARCH &&
    typeof q.gaps === "boolean" && (!Object.hasOwn(q, "interrupted") || typeof q.interrupted === "boolean") &&
    typeof q.unpriced === "boolean" && SORTS.includes(q.sort) && (q.dir === "desc" || q.dir === "asc");
  const queryKeys = (q, keys) => isObject(q) && exactly(q, Object.hasOwn(q, "interrupted") ? [...keys, "interrupted"] : keys);
  const isChoice = (c) => queryKeys(c, CHOICE_KEYS) && isQuery(c) && isInt(c.page, 1, MAX_ID);

  // The Namespace sizes of a total again, each with the same time at its overage rate. Every attempt's amount is
  // rounded down before they are added up, so a size comes to no more than its time at its rate, and to no less than it
  // was published at. added is how much more they all come to.
  function validOverage(o, sizes) {
    if (!exactly(o, OVERAGE_KEYS) || !Array.isArray(o.classes) || o.classes.length !== sizes.length) return false;
    let added = 0;
    for (const [i, c] of o.classes.entries()) {
      const was = sizes[i];
      const rate = RUNNERS[was.class].overage;
      if (!exactly(c, CLASS_KEYS) || c.class !== was.class || c.usd_micros_per_minute !== rate || c.realized_ms !== was.realized_ms ||
        !isInt(c.usd_micros, was.usd_micros, atRate(c.realized_ms, rate))) return false;
      added += c.usd_micros - was.usd_micros;
    }
    return o.added === added;
  }
  // A total adds up, so nothing drawn from it can disagree with itself: every attempt is measured, unpaired or left
  // out; Saved is Full minus Ran, the jobs not launched plus the commands stooped, and what was priced plus what was
  // not; and the runner sizes and the older amounts with no size recorded come to the cost. repriced: the report says
  // what its Namespace time comes to at overage rates, so each total with any says it too, and none without does.
  function validTotal(t, repriced) {
    const over = isObject(t) && Object.hasOwn(t, "overage");
    const interrupted = isObject(t) && Object.hasOwn(t, "interrupted");
    const keys = [...SUM_KEYS, ...(over ? ["overage"] : []), ...(interrupted ? ["interrupted", "interrupted_unknown"] : []), ...(project ? ["shared", "net_ms"] : [])];
    if (!exactly(t, keys) || !SUM_NUMBERS.every((k) => isSum(t[k]))) return false;
    if (interrupted && (!isSum(t.interrupted) || !isSum(t.interrupted_unknown) ||
      t.interrupted + t.gappy > t.runs || t.interrupted_unknown > t.unknown ||
      (t.interrupted === 0 && t.interrupted_unknown !== 0))) return false;
    if (t.runs ? !isInt(t.first, 0, MAX_ID) || !isInt(t.last, t.first, MAX_ID) : t.first !== null || t.last !== null) return false;
    if (t.measured + t.unpairedRuns + t.left !== t.runs || t.jobs_recorded > t.runs || t.attention > t.runs) return false;
    if (t.planner + t.post !== t.realized || t.without - t.with !== t.realized || t.priced + t.unpriced !== t.realized) return false;
    if (!exactly(t.outcomes, OUTCOMES) || !OUTCOMES.every((k) => isSum(t.outcomes[k])) || !Array.isArray(t.classes)) return false;
    if (project) return !over && validProjectTotal(t);
    let ms = t.legacy_priced_ms;
    let usd = t.legacy_usd_micros;
    for (const c of t.classes) {
      if (!exactly(c, CLASS_KEYS) || !Object.hasOwn(RUNNERS, c.class) || !isInt(c.usd_micros_per_minute, 0, 600000) || !isInt(c.realized_ms, 1, MAX_ID) || !isSum(c.usd_micros)) return false;
      ms += c.realized_ms;
      usd += c.usd_micros;
    }
    const sizes = t.classes.filter((c) => RUNNERS[c.class].overage);
    return ms === t.priced && usd === t.usd && over === (repriced && sizes.length > 0) && (!over || validOverage(t.overage, sizes));
  }
  // A project's total says what its jobs counted themselves, and holds nothing that only GitHub has: no job left
  // unlaunched, no runner size, no published price, and so no run at fault for lacking one.
  const validProjectTotal = (t) => isSum(t.shared) && t.shared <= t.skipped && isSum(t.net_ms) && t.jobs_recorded === t.runs &&
    t.planner === 0 && t.projected === 0 && t.outcomes.not_launched === 0 && t.dark === 0 &&
    t.classes.length === 0 && t.legacy_priced_ms === 0 && t.legacy_usd_micros === 0 && (t.priced > 0 || t.usd === 0) && t.usd <= t.priced * MAX_JOB_RATE;
  // most: how much more the whole report comes to at overage rates, or null when it does not say. No line adds more.
  const validGroups = (list, full, isKey, most) => Array.isArray(list) && list.length <= TOP && isInt(full, list.length, MAX_ID) &&
    list.every((g) => {
      const over = isObject(g) && Object.hasOwn(g, "overage_added");
      return exactly(g, ["key", ...GROUP_NUMBERS, ...(over ? ["overage_added"] : [])]) && typeof g.key === "string" && isKey(g.key) && GROUP_NUMBERS.every((k) => isSum(g[k])) &&
        g.planner <= g.realized && g.priced <= g.realized && g.measured <= g.runs && g.queue <= g.runs && (!over || (most !== null && g.priced > 0 && isInt(g.overage_added, 0, most)));
    });
  const isNumber = (k) => k !== "all" && isWorkflow(k);
  // opening: this is the answer the page came with, the only one that may say whether the badge's figure is current.
  function validSummary(s, opening) {
    const told = opening && isObject(s) && Object.hasOwn(s, LIVE_KEY);
    if (!exactly(s, told ? [...SUMMARY_KEYS, LIVE_KEY] : SUMMARY_KEYS) || (told && typeof s[LIVE_KEY] !== "boolean") || !isSum(s.today) || !isSum(s.kept)) return false;
    // A project has no workflow to choose and no README badge read for it.
    if (project && (told || s.badge_snapshot !== null || !Array.isArray(s.workflows) || s.workflows.length > 0 || !Array.isArray(s.by_workflow) || s.by_workflow.length > 0)) return false;
    if (!isObject(s.sources) || !Object.entries(s.sources).every(([k, n]) => REFS.includes(k) && isSum(n))) return false;
    if (!Array.isArray(s.workflows) || !s.workflows.every((w) => exactly(w, ["id", "name"]) && isInt(w.id, 1, MAX_ID) && isLabel(w.name))) return false;
    const repriced = isObject(s.all) && Object.hasOwn(s.all, "overage");
    if (!validTotal(s.all, repriced) || !validTotal(s.last30, repriced) || s.all.runs > s.kept || s.last30.runs > s.all.runs || !isInt(s.labeled, 0, s.all.runs)) return false;
    // Only days some attempt in view started on, in order.
    if (!Array.isArray(s.days) || !s.days.every((d, i) => exactly(d, ["day", "totals"]) && isInt(d.day, i ? s.days[i - 1].day + 1 : 0, MAX_ID) && validTotal(d.totals, repriced) && d.totals.runs > 0)) return false;
    const n = s.group_counts;
    const most = repriced ? s.all.overage.added : null;
    return exactly(n, ["source", "workflow", "pr", "branch"]) && validGroups(s.by_source, n.source, (k) => REFS.includes(k), most) && validGroups(s.by_workflow, n.workflow, isNumber, most) &&
      validGroups(s.by_pr, n.pr, isNumber, most) && validGroups(s.by_branch, n.branch, (k) => k !== "" && isLabel(k), most) && (s.badge_snapshot === null || validSnapshot(s.badge_snapshot));
  }
  // Every answer is of the report the page opened on. A repository on GitHub is known by its name. A project is known by
  // its provider and its path, since its name can be one the service looks up as it answers, and may not have next time.
  const validHead = (h, schema, repo, mode) => h.schema === schema && typeof h.repo === "string" && (project ? SOURCE : REPO).test(h.repo) &&
    (project ? validProvider(h.provider) && h.provider.id === project.id && h.provider.path === project.path : repo === null || h.repo.toLowerCase() === repo.toLowerCase()) &&
    (h.mode === "public" || h.mode === "private") && (mode === null || h.mode === mode);
  const headKeys = (keys) => (project ? [...keys, "provider"] : keys);
  // A run attempt's own page holds that one record, and nothing follows it. It lists the commands it has, so it never
  // points to another page for them.
  const validAttempt = (h, repo) => exactly(h, headKeys(["schema", "repo", "mode", "rows", "next"])) && validHead(h, project ? PROJECT_RUN_SCHEMA : RUN_SCHEMA, repo, null) &&
    h.next === null && Array.isArray(h.rows) && h.rows.length === 1 && validRow(h.rows[0], h.mode) && (!project || h.rows[0].detail !== "page");
  // offset: only on the page an older link opens. That link names a place in the history, not a page, so its list
  // starts there and runs to the end of the page that place is on.
  // The pages hold every attempt in view and the list holds every one its page has, so "Runs 21 to 40 of 124" is
  // never said of a list that is short. mode: null for the answer the page came with, which sets it.
  function validReport(h, repo, mode) {
    const placed = isObject(h) && Object.hasOwn(h, "offset");
    if (!exactly(h, headKeys(placed ? [...REPORT_KEYS, "offset"] : REPORT_KEYS)) || !validHead(h, project ? PROJECT_REPORT_SCHEMA : REPORT_SCHEMA, repo, mode)) return false;
    if (!isSum(h.unlabeled) || !queryKeys(h.query, QUERY_KEYS) || !isQuery(h.query) || !validSummary(h.summary, mode === null)) return false;
    const { runs } = h.summary.all;
    if (h.pages !== Math.max(1, Math.ceil(runs / PAGE_SIZE)) || !isInt(h.page, 1, h.pages)) return false;
    if (placed && (!isInt(h.offset, 0, runs) || h.page !== Math.min(1 + Math.floor(h.offset / PAGE_SIZE), h.pages))) return false;
    const start = placed ? h.offset : (h.page - 1) * PAGE_SIZE;
    return Array.isArray(h.rows) && h.rows.length === Math.min(h.page * PAGE_SIZE, runs) - start && h.rows.every((r) => validRow(r, h.mode));
  }

  // ---------- words and numbers ----------
  const numbers = new Intl.NumberFormat("en-US");
  const count = (n) => numbers.format(n);
  const plural = (n, one, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`;
  const capital = (s) => `${s[0].toUpperCase()}${s.slice(1)}`;
  const decimal = (v, digits) => new Intl.NumberFormat("en-US", { maximumFractionDigits: digits }).format(v);
  const sig = (v, digits) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: digits }).format(v);
  const exact = (ms) => `${count(ms)} ms`;
  function elapsedParts(ms) {
    let minutes = Math.floor(ms / MINUTE_MS);
    return [[525600, "y"], [10080, "w"], [1440, "d"], [60, "h"], [1, "m"]].flatMap(([size, unit]) => {
      const value = Math.floor(minutes / size);
      minutes %= size;
      return value ? [[count(value), unit]] : [];
    });
  }
  function dur(ms) {
    if (ms === 0) return "0 s";
    if (ms < 1000) return `${ms} ms`;
    if (ms < 10000) return `${(Math.floor(ms / 100) / 10).toFixed(1)} s`;
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s} s`;
    if (ms < HOUR_MS) return s % 60 ? `${Math.floor(s / 60)} m ${s % 60} s` : `${s / 60} m`;
    return elapsedParts(ms).map(([n, unit]) => `${n}${unit}`).join(", ");
  }
  // Under a hundredth of an hour, three significant figures, so a positive time never reads as 0 h.
  const hoursOf = (ms) => (ms > 0 && ms < 36000 ? sig(ms / HOUR_MS, 3) : decimal(ms / HOUR_MS, 4));
  // Minutes as a price multiplies them: four significant figures, or tenths once there are a hundred.
  const minutesOf = (ms) => (ms < 100 * MINUTE_MS ? sig(ms / MINUTE_MS, 4) : decimal(ms / MINUTE_MS, 1));
  const usd = (v) => new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: v > 0 && v < 1 ? 4 : 2 }).format(v);
  // Millionths of a dollar, as dollars: cents from a dollar up, finer below so a small figure is not 0.
  // A positive estimate never shows as zero: under a hundredth of a cent reads as less than that.
  const money = (micros) => (micros > 0 && micros < 100 ? "<$0.0001" : usd(micros / 1e6));
  // A published rate, as its source prints it: $0.002, $0.010.
  const rateText = (micros) => (micros === 0 ? "$0" : new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 3, maximumFractionDigits: 6 }).format(micros / 1e6));
  const pct = (part, whole) => {
    if (whole <= 0) return null;
    const p = (Math.abs(part) / whole) * 100;
    if (p > 99 && p < 100) return ">99%";
    return p > 0 && p < 1 ? "<1%" : `${Math.round(p)}%`;
  };
  const microsText = (micros) => `${count(micros)} millionths of a US dollar`;
  // Energy and carbon rest on averages, so two significant figures after "about". A positive figure too
  // small to show reads as less than the smallest one shown, never as zero; a measured zero stays 0.
  // No-break spaces keep each figure on one line, its number with its unit.
  const kwhText = (v) => (v === 0 ? "0\u00a0kWh" : v < 0.0001 ? "<0.0001\u00a0kWh" : `about\u00a0${sig(v, 2)}\u00a0kWh`);
  function co2Text(g) {
    if (g === 0) return "0\u00a0g\u00a0CO2e";
    if (g < 0.01) return "<0.01\u00a0g\u00a0CO2e";
    return Number(g.toPrecision(2)) >= 1000 ? `about\u00a0${sig(g / 1000, 2)}\u00a0kg\u00a0CO2e` : `about\u00a0${sig(g, 2)}\u00a0g\u00a0CO2e`;
  }
  function share(part, whole) {
    if (whole <= 0) return null;
    const p = (part / whole) * 100;
    return p > 0 && p < 1 ? "<1%" : `${Math.round(p)}%`;
  }
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const two = (n) => String(n).padStart(2, "0");
  const dayOf = (sec) => Math.floor(sec / DAY);
  function dayText(d, year) {
    const t = new Date(d * DAY * 1000);
    return `${t.getUTCDate()} ${MONTHS[t.getUTCMonth()]}${year ? ` ${t.getUTCFullYear()}` : ""}`;
  }
  function stamp(sec, year = false) {
    const t = new Date(sec * 1000);
    return `${dayText(dayOf(sec), year)}, ${two(t.getUTCHours())}:${two(t.getUTCMinutes())}`;
  }
  const iso = (sec) => new Date(sec * 1000).toISOString().replace(".000Z", "Z");
  function span(first, last) {
    const a = dayOf(first);
    const b = dayOf(last);
    if (a === b) return `on ${dayText(a, true)}`;
    const same = new Date(a * DAY * 1000).getUTCFullYear() === new Date(b * DAY * 1000).getUTCFullYear();
    return `from ${dayText(a, !same)} to ${dayText(b, true)}`;
  }
  const clip = (s) => (s.length > 80 ? `${s.slice(0, 79)}…` : s);

  // ---------- nodes ----------
  function props(node, p) {
    if (!p) return node;
    for (const [k, v] of Object.entries(p)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "text") node.textContent = String(v);
      else if (k === "on") for (const [type, fn] of Object.entries(v)) node.addEventListener(type, fn);
      else if (k === "data") for (const [dk, dv] of Object.entries(v)) node.dataset[dk] = String(dv);
      else if (k === "vars") for (const [vk, vv] of Object.entries(v)) node.style.setProperty(vk, vv);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    return node;
  }
  function kids(node, list) {
    for (const kid of [list].flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : String(kid));
    }
    return node;
  }
  const el = (tag, p, ...k) => kids(props(document.createElement(tag), p), k);
  const sv = (tag, p, ...k) => kids(props(document.createElementNS(SVGNS, tag), p), k);
  const byId = (id) => document.getElementById(id);
  const arrow = () => sv("svg", { viewBox: "0 0 10 10", "aria-hidden": "true", focusable: "false" }, sv("path", { d: "M3 1.5h5.5V7M8.5 1.5 1.5 8.5" }));
  const chevron = () => sv("svg", { viewBox: "0 0 10 10", "aria-hidden": "true", focusable: "false" }, sv("path", { d: "M3 1.5 7 5l-4 3.5" }));
  const external = (href, ...label) => el("a", { href, class: "ext" }, ...label, arrow());
  // The same where there is an address, and its words alone where there is none.
  const outside = (href, ...label) => (href === null ? el("span", null, ...label) : external(href, ...label));
  const na = (text) => el("span", { class: "na", text });
  // The parts sit in a flex row; the spaces between them only matter to readers of the text.
  const spaced = (parts) => parts.flatMap((part, i) => (i ? [" ", part] : [part]));
  // One bar in parts, each as wide as its share of top, in the order given. Any positive part leaves a sliver. The
  // words beside a bar say the same, so the bar itself is hidden from assistive technology.
  const stack = (parts, top, cls = "") => el("span", { class: `stack${cls ? ` ${cls}` : ""}`, "aria-hidden": "true" },
    parts.filter(([, v]) => v > 0).map(([kind, v]) => el("span", { class: `k-${kind}`, vars: { "--w": `${top > 0 ? (v / top) * 100 : 0}%` } })));
  const calm = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---------- the page's data ----------
  let first = null;
  try {
    first = JSON.parse(byId("stoop-data")?.textContent ?? "");
  } catch {
    first = null;
  }
  if ([PROJECT_RUN_SCHEMA, PROJECT_REPORT_SCHEMA].includes(first?.schema) && validProvider(first.provider)) project = first.provider;
  // where: the report's path exactly as the service served this page, prefix and case included, the run it is the page
  // of, and the repository a GitHub path names. Null when the page is read from somewhere else, such as a saved copy.
  const where = (() => {
    const path = location.pathname.replace(/\/+$/, "");
    const at = (project ? PROJECT_PAGE : PAGE).exec(path);
    if (!at) return null;
    return project ? { base: at[1], run: at[2] ?? null, repo: null }
      : { base: `${at[1] ?? ""}/${at[2]}/${at[3]}`, run: at[4] === undefined ? null : `${Number(at[4])}/${Number(at[5])}`, repo: `${at[2]}/${at[3]}` };
  })();
  const keyOf = (r) => (project ? r.key : `${r.run.id}/${r.run.attempt}`);
  // A run attempt's page holds its one record; the report holds the totals and a page of runs. The path says which
  // this is, or the data itself when there is no path to say.
  const attemptPage = where ? where.run !== null : first?.schema === (project ? PROJECT_RUN_SCHEMA : RUN_SCHEMA);
  const named = where?.repo ?? null;
  const sound = (!project || !where || where.base.toLowerCase() === project.path.toLowerCase()) &&
    (attemptPage ? validAttempt(first, named) && (!where || keyOf(first.rows[0]) === where.run) : validReport(first, named, null));
  if (!sound) {
    const main = byId("main");
    main.replaceChildren(el("p", { class: "fatal", role: "alert", text: "This report's data did not match the expected format, so nothing is shown." }));
    return;
  }
  const repo = first.repo;
  const mode = first.mode;
  const base = where?.base ?? null;
  // A source named by IDs alone, as Bitbucket's can be, is shown by the first block of each (dashboardShort).
  const shown = repo.replace(/\{([0-9a-f]{8})-[0-9a-f-]{27}\}/g, "{$1…}");
  const slug = project ? repo.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-|-$/g, "") : repo.replace("/", "-");
  const gh = (path) => `https://github.com/${repo}/${path}`;

  // ---------- whose CI, in its own words ----------
  // run and attempt are what one of its runs is called, one the short form of the second, and change is what a pull
  // request is called where the source is kept. A project's report calls each of its runs by one word throughout.
  const noun = project
    ? { host: project.name, run: project.run, attempt: project.run, one: project.run, change: project.change, mark: project.mark }
    : { host: "GitHub", run: "run", attempt: "run attempt", one: "attempt", change: "pull request", mark: "#" };
  const NO_MATCH = `no ${noun.attempt} matches the filters`;
  // "PR #17", or "MR !17" where a pull request is a merge request.
  const shortChange = (n) => `${noun.change.split(" ").map((w) => w[0].toUpperCase()).join("")} ${noun.mark}${n}`;
  // What a run came from, by the kind of ref. GitLab queues merges in a train. The ref of a job that named none, or
  // that an older Stoop reported, is not recorded.
  const SOURCE_TEXT = Object.fromEntries(SOURCES);
  if (project) {
    SOURCE_TEXT.pull_request = `${capital(project.change)}s`;
    SOURCE_TEXT.merge_queue = project.mark === "!" ? "Merge train" : "Merge queue";
    SOURCE_TEXT.other = "Not recorded";
  }
  // GitHub says when a run started. Elsewhere the page has the first sign of it: the first command a job measured, or
  // the first report to arrive.
  const began = project ? "first seen" : "started";
  // The outcomes a job can have, and no key for one it cannot: only GitHub's planner leaves a job unlaunched.
  const KINDS = project ? OUTCOMES.filter((k) => k !== "not_launched") : OUTCOMES;
  // A branch or tag as a reader knows it. Some providers name it by its whole ref.
  const branchText = (name) => clip(project ? name.replace(/^refs\/(?:heads|tags)\//, "") : name);
  // The run's own page here; and where its provider shows it, its commit and its change, or null where no address is
  // known. shaOf: the commit, or null when no job named it.
  const pageOf = (r) => (project ? `${base}/-/runs/${encodeURIComponent(r.key)}` : `${base}/runs/${r.run.id}/attempts/${r.run.attempt}`);
  const runLink = (r) => (project ? r.url : gh(`actions/runs/${r.run.id}/attempts/${r.run.attempt}`));
  const shaOf = (r) => (project ? r.commit : r.run.head_sha);
  const commitLink = (sha) => (project ? project.commits && project.commits + sha : gh(`commit/${sha}`));
  const changeLink = (n) => (project ? project.changes && project.changes + n : gh(`pull/${n}`));
  // The way back in for a reader whose session ended. A project whose reader could sign in at more than one place has
  // none of its own, and its address offers them all.
  const signInLink = () => (project ? project.sign_in || location.pathname : `/auth/login?return=${encodeURIComponent(location.pathname)}`);
  // only: the one record of a run attempt's page, and single its key. view: the report as the service last answered,
  // and the only thing drawn from; there is none on a run attempt's page.
  const only = attemptPage ? first.rows[0] : null;
  const single = only ? keyOf(only) : null;
  // The README badge's figure stands apart from everything a choice changes, so it is taken out of each answer: badge
  // holds the one the page opened with, and nothing drawn from a later answer can put another in its place. live: true
  // for the current figure, false when it could not be read, and null from an older service, which does not say.
  function withoutBadge(answer) {
    delete answer.summary.badge_snapshot;
    delete answer.summary[LIVE_KEY];
    return answer;
  }
  let badge = only ? null : { live: first.summary[LIVE_KEY] ?? null, reading: first.summary.badge_snapshot };
  let view = only ? null : withoutBadge(first);
  // asked: the choice whose answer is on its way. turn numbers the questions, so an answer to an earlier one is
  // dropped whatever order they come back in, and stopper cancels it.
  let asked = null;
  let turn = 0;
  let stopper = null;
  // trouble: what went wrong with the last question. What was drawn stays, and the reader can ask again.
  let trouble = null;
  let open = null;
  let gone = false;
  // typing: the search field holds words not searched for yet, so nothing drawn may replace them.
  let typing = false;
  // followed: the in-page link the reader last took, and landing the section an address or a link led to, so that
  // focus and scroll can go there once the answer is drawn and everything above it has the height it will keep.
  let followed = null;
  let landing = "";
  // shadow: a run in view carries a shadow estimate. That planner setting is gone, so the estimate
  // is shown only for older records that hold one, apart from every total, and never offered.
  let shadow = false;

  const blank = () => ({ source: "all", workflow: "all", q: "", gaps: false, interrupted: false, unpriced: false, sort: "started", dir: "desc", page: 1 });
  const sameKey = (a, b, k) => k === "interrupted" ? Boolean(a[k]) === Boolean(b[k]) : a[k] === b[k];
  const same = (a, b) => [...CHOICE_KEYS, "interrupted"].every((k) => sameKey(a, b, k));
  const sameFilters = (a, b) => FILTER_KEYS.every((k) => sameKey(a, b, k));
  const filtering = (c) => !sameFilters(c, blank());
  // drawn: the choice the page shows. heading: the one it is on its way to, or shows already.
  const drawn = () => ({ ...blank(), ...view.query, page: view.page });
  const heading = () => asked ?? drawn();
  // placed: an older link opened this list part way down a page, so it is not yet the whole of any page.
  const placed = () => Object.hasOwn(view, "offset");

  // ---------- one run attempt's own figures ----------
  const unread = (t) => t.partial + t.unavailable + t.pending;
  const interruptedOf = (r) => r.run.conclusion === "cancelled" && r.totals.partial > 0 &&
    r.totals.unavailable + r.totals.pending + r.savings.unverified + r.savings.conflicts === 0;
  const hasGap = (r) => !interruptedOf(r) && r.savings.unknown + r.savings.unverified + r.savings.conflicts + unread(r.totals) > 0;
  // Compared: a version 2 record with its Full and Ran comparison. Measured: a compared record whose
  // comparison holds at least one command with both timings. Only measured records add to the totals. A
  // version 1 record's older saved figure, or a record with no comparison, is left out of them and counted
  // as left out. A comparison that holds only commands without both timings measures nothing either, so
  // its run is counted as unpaired and its commands stay counted as not paired. None of them is zero: a
  // measured zero is a run whose paired commands all ran.
  const cmpOf = (r) => (r.v === 2 && r.comparison ? r.comparison : null);
  const measuredOf = (r) => {
    const c = cmpOf(r);
    return c !== null && c.matched > 0 ? c : null;
  };
  const savedOf = (r) => (cmpOf(r) ? r.savings.realized_ms : 0);
  const costOf = (r) => (cmpOf(r) ? r.cost : null);
  const pricedOf = (r) => costOf(r)?.priced_ms ?? 0;
  const unpricedOf = (r) => costOf(r)?.unpriced_ms ?? 0;
  const usdOf = (r) => costOf(r)?.usd_micros ?? 0;
  const pairOf = (c) => (Object.hasOwn(c, "without_ms") ? c : null);
  const classesOf = (r) => (measuredOf(r) ? r.breakdown?.classes ?? [] : []);
  // One attempt's Namespace sizes at overage rates, in the shape the service totals them in: each size's time at its
  // rate, rounded down to a millionth of a dollar as its published amount is. An attempt with none has nothing here,
  // and an amount published before sizes were recorded is never priced again.
  function overageOf(r) {
    const sizes = classesOf(r).filter((c) => RUNNERS[c.class].overage);
    if (!sizes.length) return null;
    const classes = sizes.map((c) => ({ ...c, usd_micros_per_minute: RUNNERS[c.class].overage, usd_micros: atRate(c.realized_ms, RUNNERS[c.class].overage) }));
    return { added: classes.reduce((sum, c, i) => sum + c.usd_micros - sizes[i].usd_micros, 0), classes };
  }
  // Overage is shown where the report's own totals carry it, so its runs never say more than they do. One attempt's own
  // page has no totals but its record's.
  const repriced = () => !project && (only !== null || Object.hasOwn(view.summary.all, "overage"));
  // One attempt in the shape the service totals a report in, so its own page draws with the same blocks.
  function totalsOf(r) {
    const s = r.savings;
    const c = cmpOf(r);
    const m = measuredOf(r);
    const old = r.v === 2 ? r.cost : null;
    const gap = hasGap(r);
    // Few jobs outside GitHub are given a rate, so having none is no fault in a run.
    const dark = !project && Boolean(m) && savedOf(r) > 0 && pricedOf(r) === 0;
    const overage = overageOf(r);
    return {
      ...r.totals, runs: 1, first: r.run.started_at, last: r.run.started_at,
      measured: m ? 1 : 0, unpairedRuns: c && !m ? 1 : 0, left: c ? 0 : 1, matched: c?.matched ?? 0, unmatched: c?.unmatched ?? 0,
      without: c?.without_ms ?? 0, with: c?.with_ms ?? 0, realized: savedOf(r), planner: c ? s.planner_ms : 0, post: c ? s.post_launch_ms : 0,
      usd: usdOf(r), priced: pricedOf(r), unpriced: unpricedOf(r), unpricedRuns: unpricedOf(r) > 0 ? 1 : 0,
      projected: s.projected_ms, pusd: old?.projected_usd_micros ?? 0, ppriced: old?.projected_priced_ms ?? 0, punpriced: old ? old.projected_unpriced_ms : s.projected_ms,
      overlap: s.overlap_commands, unknown: s.unknown, unverified: s.unverified, conflicts: s.conflicts,
      gappy: gap ? 1 : 0, interrupted: interruptedOf(r) ? 1 : 0, interrupted_unknown: interruptedOf(r) ? s.unknown : 0,
      dark: dark ? 1 : 0, attention: gap || dark ? 1 : 0,
      jobs_recorded: r.breakdown ? 1 : 0, outcomes: r.breakdown?.jobs ?? { full: 0, mixed: 0, stooped: 0, not_launched: 0, other: 0 },
      classes: classesOf(r), legacy_priced_ms: r.breakdown ? 0 : pricedOf(r), legacy_usd_micros: r.breakdown ? 0 : usdOf(r),
      ...(overage ? { overage } : {}), ...(project ? { shared: r.shared, net_ms: r.net_ms } : {}),
    };
  }

  function workflowNames() {
    if (only) return new Map([[String(only.run.workflow_id), only.workflow]]);
    return new Map(view.summary.workflows.map((w) => [String(w.id), w.name]));
  }
  const workflowOf = (r, names) => r.workflow ?? names.get(String(r.run.workflow_id)) ?? null;

  // ---------- the choice, in words ----------
  // The filters of a choice. The strip names them, and so does every statement of what a total covers.
  function filterWords(c) {
    const what = [];
    if (c.source !== "all") what.push(project && c.source === "other" ? "source not recorded" : SOURCE_TEXT[c.source]);
    if (c.workflow !== "all") {
      const name = workflowNames().get(c.workflow) ?? null;
      what.push(name === null ? `workflow ${c.workflow}` : `workflow ${clip(name)}`);
    }
    if (c.q !== "") what.push(`“${clip(c.q)}”`);
    if (c.gaps) what.push("with evidence gaps");
    if (c.interrupted) what.push(`interrupted ${noun.one}s`);
    if (c.unpriced) what.push("with time not priced");
    return what;
  }
  // "Filters: Pull requests, workflow CI." or "No filters: all branches and workflows."
  function filterStatement() {
    const words = filterWords(view.query);
    return [el("b", { text: words.length ? "Filters:" : "No filters:" }), ` ${words.length ? `${words.join(", ")}.` : project ? `every ${noun.run} kept.` : "all branches and workflows."}`];
  }
  // Which runs of the ones in view this page lists: "Runs 21 to 40 of 124".
  const startOf = () => view.offset ?? (view.page - 1) * PAGE_SIZE;
  function rangeText() {
    const n = view.rows.length;
    const at = startOf() + 1;
    return `${capital(noun.run)}${n === 1 ? ` ${count(at)}` : `s ${count(at)} to ${count(at + n - 1)}`} of ${count(view.summary.all.runs)}`;
  }

  // ---------- the fragment: which section, and which choice ----------
  // What a search can hold: up to 200 characters, with no control character and no lone half of a surrogate pair, as
  // neither has a place in the header that carries it.
  const tidy = (s) => s.slice(0, MAX_SEARCH).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").replace(/[\ud800-\udfff]/gu, "").trim();
  // "#ledger?source=merge_queue&q=%23107&page=2": the part before "?" names a section, the rest the whole choice, and
  // anything not named is as the report opens. A fragment without "?" only moves to its section.
  function readHash() {
    const raw = location.hash.slice(1);
    const at = raw.indexOf("?");
    const section = at === -1 ? raw : raw.slice(0, at);
    const out = { section: /^[a-z][a-z-]{0,31}$/.test(section) ? section : "", want: null };
    if (at === -1) return out;
    const params = new URLSearchParams(raw.slice(at + 1));
    const c = blank();
    const source = params.get("source");
    if (SOURCES.some(([v]) => v === source)) c.source = source;
    const workflow = params.get("workflow") ?? "";
    if (!project && isWorkflow(workflow)) c.workflow = workflow;
    c.q = tidy(params.get("q") ?? "");
    c.gaps = params.get("gaps") === "1";
    c.interrupted = params.get("interrupted") === "1";
    c.unpriced = params.get("unpriced") === "1";
    const sort = params.get("sort");
    if (SORTS.includes(sort)) c.sort = sort;
    if (params.get("dir") === "asc") c.dir = "asc";
    const page = params.get("page") ?? "";
    if (/^[1-9][0-9]{0,8}$/.test(page)) c.page = Number(page);
    out.want = c;
    return out;
  }
  function paramsOf(c) {
    const params = new URLSearchParams();
    if (c.source !== "all") params.set("source", c.source);
    if (c.workflow !== "all") params.set("workflow", c.workflow);
    if (c.q !== "") params.set("q", c.q);
    if (c.gaps) params.set("gaps", "1");
    if (c.interrupted) params.set("interrupted", "1");
    if (c.unpriced) params.set("unpriced", "1");
    if (c.sort !== "started") params.set("sort", c.sort);
    if (c.dir !== "desc") params.set("dir", c.dir);
    if (c.page > 1) params.set("page", String(c.page));
    return params.toString();
  }
  // A link that asks for a choice always names one, so the report as it opens is "?page=1".
  const linkTo = (section, c) => `#${section}?${paramsOf(c) || "page=1"}`;
  // A link that only moves names the choice held, so the address can still be shared, and asks for nothing.
  function placeOf(section) {
    const held = single || placed() ? "" : paramsOf(heading());
    return `#${section}${held ? `?${held}` : ""}`;
  }
  // A link that shows only some of the runs: the choice drawn, with these filters changed, from its first page. Its
  // address follows the choice, so what it narrows to is kept beside it, to know the same line in another answer.
  const drill = (change, ...label) => el("a", { class: "drill", href: linkTo("ledger", { ...drawn(), ...change, page: 1 }), data: { narrows: paramsOf({ ...blank(), ...change }) } }, ...label);
  // The same, from a run page, into the report.
  const fromReport = (change) => `${base}${linkTo("ledger", { ...blank(), ...change })}`;

  // Each history entry keeps the choice it was made with, so Back and Forward return to it. here: the entry an older
  // link opened part way down a page, which asks for nothing while that is still what is drawn.
  const STATE = 2;
  const entry = (want, here = false) => ({ stoop: STATE, want, here });

  // The strip's height, for the sections to stop below it.
  const measureStrip = () => {
    const strip = byId("strip");
    if (strip) document.documentElement.style.setProperty("--strip-h", `${Math.ceil(strip.getBoundingClientRect().height)}px`);
  };
  function show(id) {
    const target = byId(id);
    if (!target || target.closest("[hidden]")) return;
    measureStrip();
    target.scrollIntoView({ block: "start", behavior: calm() ? "auto" : "smooth" });
  }
  // Moves to the section a link names. A step above the list is already where its runs will be, so it stays under the
  // hand that took it: were the page to move, a second press there would land on the chart and open a run.
  function lead(section) {
    if (followed?.closest(".ledger-head") && followed.getAttribute("href") === location.hash) return;
    show(section);
  }
  // A link into the page makes a new entry with no state of its own: its fragment says what to show, and the page
  // moves to its section. Back and Forward return to entries that kept their choice, and the browser puts the scroll
  // back where the reader left it.
  function arrive() {
    if (gone) return;
    const at = readHash();
    const kept = history.state?.stoop === STATE ? history.state : null;
    const want = kept && isChoice(kept.want) ? kept.want : at.want;
    if (!kept) history.replaceState(entry(single ? null : want ?? heading(), !single && at.want === null && placed()), "");
    if (!single && want && !(kept?.here && placed())) {
      // Going somewhere else leaves behind what was typed and not searched for, and going back or forward leaves
      // behind where the last link was leading.
      if (!same(want, heading())) {
        typing = false;
        if (kept) {
          followed = null;
          landing = "";
        }
      }
      ask(want);
    }
    if (!kept && at.section) {
      lead(at.section);
      landing = at.section;
    }
    // Only a question leads anywhere: a link that was already answered leaves focus and scroll where they are.
    if (asked === null) {
      followed = null;
      landing = "";
    }
  }

  // ---------- asking the service ----------
  // One question at a time, and one for each choice. A choice already drawn, or already on its way, asks nothing. A
  // newer one takes the place of the one on its way, whose answer is dropped. Nothing is asked again by itself: a
  // question that fails leaves everything as it was, says why, and waits for the reader.
  async function ask(want) {
    if (gone || !base || (asked !== null && same(want, asked))) return;
    turn += 1;
    stopper?.abort();
    stopper = null;
    asked = null;
    if (same(want, drawn()) && !placed()) {
      trouble = null;
      say("");
      showState();
      return;
    }
    const mine = turn;
    stopper = new AbortController();
    asked = want;
    if (trouble && !same(trouble.want, want)) trouble = null;
    showState();
    say(`Loading ${askedWords(want).toLowerCase()}.`);
    const { answer, why, signin = false } = await fetchReport(want, stopper.signal);
    // Signing out empties the page, and a newer question has taken this one's place, so there is nothing to draw.
    if (gone || mine !== turn) return;
    asked = null;
    stopper = null;
    if (answer) {
      take(answer, want);
      return;
    }
    // A search that did not go through stays in its field, for another try.
    if (want.q !== view.query.q) typing = true;
    trouble = { want, why, signin };
    followed = null;
    landing = "";
    say("");
    keepFocus(showState);
  }

  // Asks for one page of the report. Returns the answer, or why there is none, as the end of a sentence.
  async function fetchReport(want, signal) {
    const params = new URLSearchParams({ view: "report", page: String(want.page) });
    if (want.source !== "all") params.set("source", want.source);
    if (want.workflow !== "all") params.set("workflow", want.workflow);
    if (want.gaps) params.set("gaps", "1");
    if (want.interrupted) params.set("interrupted", "1");
    if (want.unpriced) params.set("unpriced", "1");
    if (want.sort !== "started") params.set("sort", want.sort);
    if (want.dir !== "desc") params.set("dir", want.dir);
    // A search can name a private branch, so it travels in a header and never in an address. The rates do too, since an
    // older service refuses a query it does not know and takes no notice of a header.
    const headers = { accept: "application/json", "x-stoop-rates": "overage", "x-stoop-coverage": "interruptions",
      ...(want.q === "" ? {} : { "x-stoop-search": encodeURIComponent(want.q) }) };
    try {
      const response = await fetch(`${base}/data.json?${params}`, { credentials: "same-origin", cache: "no-store", redirect: "error", headers, signal });
      if (response.status === 401) return { why: "your session ended.", signin: true };
      if (response.status === 400) return { why: "the service refused what was asked for." };
      if (response.status === 404) return { why: "the server answered 404. The report may have been withdrawn, or your access to it may have ended." };
      if (response.status === 409) return { why: "the report changed while it was being read." };
      if (response.status === 429) return { why: "the server answered 429, too many requests for now. Wait a little, then try again." };
      if (!response.ok) return { why: `the server answered ${response.status}.` };
      const answer = await response.json().catch(() => null);
      // The answer has to be to the question asked: the service clamps a page past the end, and changes nothing else.
      if (validReport(answer, repo, mode) && !Object.hasOwn(answer, "offset") &&
        [...QUERY_KEYS, "interrupted"].every((k) => sameKey(answer.query, want, k))) return { answer: withoutBadge(answer) };
      return { why: "the answer did not match the expected format." };
    } catch {
      return { why: "the connection failed. Check it, then try again." };
    }
  }

  // An answer is one reading of the whole report, so it replaces all of what was drawn. When only the runs differ,
  // everything outside them already says what the answer says, and is left alone.
  function take(answer, want) {
    const still = sameFilters(answer.query, view.query) && answer.unlabeled === view.unlabeled && equal(answer.summary, view.summary);
    // The link the reader took here, unless they have gone on to something else since.
    const from = followed !== null && [followed, document.body, null].includes(document.activeElement) ? followed : null;
    const to = still ? "" : landing;
    followed = null;
    landing = "";
    view = answer;
    trouble = null;
    if (open !== null && !view.rows.some((r) => keyOf(r) === open)) open = null;
    // The address names what is drawn: a page past the end is answered with the last one, and an older link's cursor
    // or a filter in the address's own query has been answered and replaced.
    const at = drawn();
    if (!same(at, want) || location.search !== "") {
      const hash = same(at, want) ? location.hash : linkTo(readHash().section || "ledger", at);
      history.replaceState(entry(at), "", `${location.pathname}${hash}`);
    }
    keepFocus(() => {
      if (still) drawRuns();
      else drawAll();
      showState();
    });
    // Focus follows a link the reader took to the runs: to the same step above the list, or to the line that says
    // which runs these are.
    const step = from?.dataset.go ? byId("pager").querySelector(`a[data-go="${from.dataset.go}"]`) : null;
    if (from) (step ?? byId("ledger-note")).focus({ preventScroll: true });
    if (to) show(to);
    say(view.rows.length ? `${rangeText()}${filtering(view.query) ? `, filtered: ${filterWords(view.query).join(", ")}` : ""}.` : `${capital(NO_MATCH)}.`);
  }

  // A choice made with a control: a new history entry, so Back undoes it, and one question.
  function pick(change, section = readHash().section || "overview") {
    const want = { ...heading(), page: 1, ...change };
    if (same(want, heading()) && !placed()) return;
    const held = paramsOf(want);
    const url = `${location.pathname}${held ? `#${section}?${held}` : location.hash || section !== "overview" ? `#${section}` : ""}`;
    // A control leaves the reader where they are.
    followed = null;
    landing = "";
    // Choosing again what failed goes over the entry it already has.
    if (history.state?.stoop === STATE && isChoice(history.state.want) && same(history.state.want, want)) history.replaceState(entry(want), "", url);
    else history.pushState(entry(want), "", url);
    ask(want);
  }
  function clearFilters() {
    typing = false;
    byId("f-query").value = "";
    const { source, workflow, q, gaps, interrupted, unpriced } = blank();
    // Words typed and never searched for are only taken out of the field: nothing drawn came from them.
    if (filtering(heading())) pick({ source, workflow, q, gaps, interrupted, unpriced });
    syncForm();
  }

  // ---------- what the page says while it waits, and when an answer does not come ----------
  // Heard once by a screen reader, wherever the reader is on the page.
  const say = (words) => { byId("said").textContent = words; };
  const askedWords = (want) => (!sameFilters(want, view.query) ? "The report with those filters"
    : want.sort !== view.query.sort || want.dir !== view.query.dir ? `The ${noun.run}s in that order` : `Page ${count(want.page)} of the ${noun.run}s`);
  function renderNotice() {
    const box = byId("notice");
    box.hidden = trouble === null;
    if (trouble === null) {
      box.replaceChildren();
      return;
    }
    const { want, why, signin } = trouble;
    const again = asked !== null && same(asked, want);
    // The button stays in place while it tries again, so focus stays on it.
    const old = box.querySelector("button");
    if (again && old) {
      old.textContent = "Trying again…";
      old.setAttribute("aria-disabled", "true");
      return;
    }
    box.replaceChildren(
      el("p", null, el("b", { text: `${askedWords(want)} could not be loaded:` }), ` ${why} What is shown is as it was.`),
      signin ? el("a", { href: signInLink(), text: "Sign in again" })
        : el("button", { type: "button", class: "quiet strong", on: { click: () => ask(want) } }, "Try again"));
  }
  // The search button stands out while the field holds words not searched for. The button that clears says when there
  // is nothing to clear, and stays where focus can rest on it.
  function markForm() {
    const c = heading();
    byId("f-search").classList.toggle("strong", typing && tidy(byId("f-query").value) !== c.q);
    byId("f-clear").setAttribute("aria-disabled", String(!typing && !filtering(c)));
  }
  // The controls name the choice on its way, or the one drawn. Words typed and not searched for stay as they are.
  function syncForm() {
    const c = heading();
    byId("f-source").value = c.source;
    if (!project) renderWorkflowChoice(c.workflow);
    byId("f-gaps").checked = c.gaps;
    byId("f-unpriced").checked = c.unpriced;
    if (!typing) byId("f-query").value = c.q;
    markForm();
    for (const a of byId("section-links").querySelectorAll("a")) a.setAttribute("href", placeOf(a.dataset.section));
    byId("cost-how").setAttribute("href", placeOf("pricing"));
  }
  // While an answer is on its way, what is drawn stays and is marked as waiting: the runs alone when only their page
  // or order was asked for, and every figure when the filters were.
  function showState() {
    if (single) return;
    const waiting = asked === null ? "" : sameFilters(asked, view.query) ? "runs" : "all";
    if (waiting) byId("main").dataset.asking = waiting;
    else delete byId("main").dataset.asking;
    for (const id of ["top", "overview", "where", "trend", "pricing", "worth"]) byId(id).setAttribute("aria-busy", String(waiting === "all"));
    byId("ledger").setAttribute("aria-busy", String(waiting !== ""));
    syncForm();
    renderNotice();
    measureStrip();
  }

  // ---------- the head: what this page is about ----------
  function renderHeading() {
    const crumb = byId("crumb-repo");
    if (!only) {
      crumb.setAttribute("aria-current", "page");
      return;
    }
    const u = only.run;
    const name = titleOf(only);
    document.title = `${name} · ${shown} · stoop reports`;
    byId("title").textContent = name;
    const run = byId("crumb-run");
    run.hidden = false;
    run.replaceChildren(el("span", { "aria-current": "page", text: project ? name : `Run ${u.id} · attempt ${u.attempt}` }));
    byId("lede").textContent = `One ${noun.attempt} in ${shown}${project ? `, on ${project.name}` : ""}: its command work in full against the work that ran.`;
    const context = byId("context");
    context.hidden = false;
    if (project) {
      context.replaceChildren(...[el("li", null, resultOf(only)), el("li", null, cameFrom(only)), only.workflow !== null ? el("li", { text: clip(only.workflow) }) : null].filter(Boolean));
      return;
    }
    const pr = u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `pull request #${u.pr_number}`) : null;
    let source;
    if (u.ref_kind === "pull_request") source = pr ? ["Pull request run for ", pr] : ["Pull request run, ", na("number not available")];
    else if (u.ref_kind === "merge_queue") source = pr ? ["Merge queue run for ", pr] : "Merge queue run";
    else if (u.ref_kind === "branch") source = only.branch !== null ? ["Push to ", el("span", { class: "mono", text: clip(only.branch) })] : ["Push, ", na("branch name not available")];
    else if (u.ref_kind === "tag") source = only.branch !== null ? ["Tag ", el("span", { class: "mono", text: clip(only.branch) })] : ["Tag, ", na("name not available")];
    else source = EVENT_TEXT[u.event];
    context.replaceChildren(
      el("li", null, resultOf(only)),
      el("li", null, source),
      el("li", null, only.workflow !== null ? `Workflow ${clip(only.workflow)}` : na(`workflow ${u.workflow_id}, name not available`)));
  }

  // ---------- one run, in words ----------
  // A run by its key. An ID is as long as a line, so its first block stands for it, as the first digits do for a commit,
  // and a search finds it by them; its own page has the whole of it. A number is always whole.
  const shortKey = (key) => (/^[0-9]+$/.test(key) || key.length <= 12 ? key : `${key.slice(0, 8)}…`);
  const titleOf = (r) => (project ? `${capital(project.run)} ${shortKey(r.key)}` : `Run ${r.run.id}, attempt ${r.run.attempt}`);
  // How a run ended. GitHub's word for it is in the record. Elsewhere the page asks as it opens, or one of the run's
  // own jobs said what it saw before the end, and often there is no answer at all, which is never an outcome.
  function resultOf(r) {
    if (!project) return el("span", { class: `res-mark ${r.run.conclusion}`, text: RESULT_TEXT[r.run.conclusion] });
    const f = r.facts;
    if (f === null) return el("span", { class: "na", title: `${project.name} gave this page no result for the ${project.run}`, text: "Not reported" });
    // A job reads this while the run is still going, so finding it running says nothing of how it ended.
    const early = r.snapshot && f.conclusion === "running";
    const word = early || f.conclusion === "other" ? el("span", { class: "na", text: early ? "Not reported" : "Unknown" })
      : el("span", { class: `res-mark ${f.conclusion}`, text: f.conclusion === "running" ? "Running" : RESULT_TEXT[f.conclusion] });
    return r.snapshot ? [word, " ", el("span", { class: "sub", title: `What one of its jobs read from ${project.name} before the ${project.run} ended. The final result can differ.`, text: early ? "last seen running" : "as last seen" })] : word;
  }
  // What a project's run came from: the change, the train or queue, the branch or the tag. A name with no kind recorded
  // beside it is shown as the name it is.
  function cameFrom(r) {
    const { ref_kind: kind, pr_number: n } = r.run;
    const name = r.branch === null ? null : el("span", { class: "mono", text: branchText(r.branch) });
    const change = n === null ? null : outside(changeLink(n), shortChange(n));
    if (kind === "pull_request") return change ?? [`${capital(noun.change)}, `, na("number not reported")];
    if (kind === "merge_queue") return [SOURCE_TEXT.merge_queue, change ? [" for ", change] : null];
    if (kind === "tag") return ["Tag ", name ?? na("not named")];
    return name ?? na(kind === "branch" ? "Branch not named" : "Source not recorded");
  }

  // When a project's run was first and last heard from. The first sign of it is a command's start, or the first report
  // where every job sent the older kind, which carries no start.
  function whenText(r) {
    const { started_at: a, updated_at: b } = r.run;
    if (!cmpOf(r) && a === b) return `reported ${stamp(a, true)} UTC`;
    return `${cmpOf(r) ? began : "first report"} ${stamp(a, true)} UTC, last report ${stamp(b, true)} UTC`;
  }
  // What stands beside the count of a project's runs that need attention. Only a missing timing is ever the reason.
  function timingNote(t) {
    if (!t.runs) return NO_MATCH;
    if (t.gappy) return single ? "some commands have no timing" : `of ${plural(t.runs, noun.run)}: evidence gaps`;
    if (single) return t.measured ? "every command timed and matched" : "no paired timings to measure";
    return t.left || t.unpairedRuns ? `no evidence gaps; some ${noun.run}s have no paired timings` : `every ${noun.run} in view timed and matched`;
  }

  // ---------- whether there is a cost to show ----------
  // GitHub's runners have published rates, so its report always gives a cost, or says why there is none. A job elsewhere
  // has one only if it was given a rate, and most are not. So a project's report says nothing of cost until some of
  // Saved in view was priced, or the reader asks about it, and then goes on saying it whatever the filters.
  let costs = !project;
  function noteCosts(t) {
    costs ||= t.priced > 0 || (!only && (heading().unpriced || heading().sort === "cost"));
    for (const node of document.querySelectorAll("[data-priced]")) node.hidden = !costs;
    byId("runs").classList.toggle("no-cost", !costs);
  }

  // ---------- the band: the total and exactly what it covers ----------
  // The cost tile's qualifier. An estimate of zero cannot be told apart from a free rate, so it is
  // never called free; work with no measurement is never called nothing saved.
  function costNote(t) {
    if (!t.runs) return NO_MATCH;
    if (!t.measured) return "no Full and Ran timings in view";
    if (!t.realized) return t.unknown ? "no measured saving to price" : "nothing saved in view";
    if (!t.priced) return project ? "no job was given a rate" : "no published rate for these runners";
    const part = t.unpriced ? `for ${share(t.priced, t.realized)} of Saved` : "";
    if (!t.usd) return `${part ? `${part}; ` : ""}rounds to $0, a free rate or under a millionth`;
    return part ? `${part}; the rest is not priced` : `an estimate at ${project ? "the jobs' own" : "published"} rates, not a bill`;
  }
  function costWord(t) {
    if (t.priced) return money(t.usd);
    if (!t.measured || (!t.realized && t.unknown)) return "Not measured";
    return t.realized ? "Not priced" : money(0);
  }
  // The estimate with Namespace at overage rates: what it came to as published, and how much more its sizes add. The
  // rest of it, GitHub's runners and amounts with no size recorded, stays as it was published.
  const overageUsd = (t) => t.usd + t.overage.added;
  function attentionItems(t) {
    const items = [];
    if (t.gappy) items.push(single ? el("span", { text: `Evidence gaps in this ${noun.one}` }) : drill({ gaps: true }, `${plural(t.gappy, noun.run)} with evidence gaps`));
    if (t.interrupted) {
      const message = `${plural(t.interrupted, "cancelled attempt")} with a partial record; unfinished timings are unknown and left out of Saved`;
      items.push(single ? el("span", { text: message }) : drill({ interrupted: true }, message));
    }
    if (t.unpricedRuns && !project) {
      const what = single ? `${dur(t.unpriced)} of Saved not priced` : `${dur(t.unpriced)} not priced, in ${plural(t.unpricedRuns, "run")}`;
      items.push(single ? el("span", { text: what }) : drill({ unpriced: true }, what));
    }
    return items;
  }
  // A small bar for each UTC day in view: when Saved accrued, at a glance.
  function renderSpark(days, t) {
    const host = byId("spark");
    if (!days.length || !t.measured) {
      host.replaceChildren();
      return;
    }
    const hi = days[days.length - 1].day;
    const n = Math.min(90, hi - days[0].day + 1);
    const start = hi - n + 1;
    const top = Math.max(1, ...days.map((d) => d.totals.realized));
    const W = 240;
    const H = 30;
    const slot = W / n;
    host.replaceChildren(sv("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none" },
      days.filter((d) => d.day >= start && d.totals.realized > 0).map(({ day, totals }) => {
        const h = Math.max(1.5, (totals.realized / top) * H);
        return sv("rect", { x: ((day - start) * slot + slot * 0.12).toFixed(2), y: (H - h).toFixed(2), width: Math.max(0.8, slot * 0.76).toFixed(2), height: h.toFixed(2) });
      })));
  }
  // Full, the command work in full, and Ran, the work that ran, on one zero and one scale. Saved is what is left: a bar
  // as tall as theirs from the end of Ran to the end of Full, in its two parts, commands stooped and then jobs not
  // launched. The line under it names each part in the same order, with its time.
  function pairBars(full, ran, planner, { ids = {}, small = false } = {}) {
    const top = Math.max(full, ran, 1);
    // A positive time always leaves a sliver, so a small Ran figure is still drawn.
    const w = (v) => `${v > 0 ? Math.max(0.6, (v / top) * 100) : 0}%`;
    const row = (cls, label, v, id, bar) => el("div", { class: `pr ${cls}` },
      el("span", { class: "pl", text: label }),
      el("span", { class: "pt", "aria-hidden": "true" }, bar),
      el("span", { class: "pval num", id: id ?? null, title: exact(v), data: { ms: v }, text: dur(v) }));
    const bar = (v) => el("span", { class: "pf", vars: { "--w": w(v) } });
    const saved = full - ran;
    // Only GitHub's planner can leave a job out, so a project's Saved is all of one kind and needs no split.
    const parts = saved > 0 ? [["stooped", "Commands stooped", saved - planner], ["not_launched", "Jobs not launched", planner]].slice(0, project ? 1 : 2) : [];
    const gain = parts.length ? el("span", { class: "gain", vars: { "--a": w(ran), "--b": w(full) } },
      parts.filter(([, , v]) => v > 0).map(([kind, , v]) => el("span", { class: `k-${kind}`, vars: { "--w": `${(v / saved) * 100}%` } }))) : null;
    return el("div", { class: `pair${small ? " small" : ""}` },
      row("wo", "Full", full, ids.full, bar(full)),
      row("wi", "Ran", ran, ids.ran, bar(ran)),
      row("sv", "Saved", saved, null, gain),
      gain && !project ? el("dl", { class: "parts" }, parts.map(([kind, label, v]) => el("div", null,
        el("dt", null, el("span", { class: `sw k-${kind}`, "aria-hidden": "true" }), label),
        el("dd", { class: "num", title: exact(v), data: { part: kind, ms: v }, text: dur(v) })))) : null);
  }
  // Runs whose record carries no Full and Ran: an older one of GitHub's, or a project's whose jobs sent none.
  const leftText = (n) => (project ? `${plural(n, noun.run)} with no timings` : plural(n, single ? "older record" : "older run"));
  const ofFull = (saved, full) => (full > 0 ? `${pct(saved, full)} of Full` : "");
  const pairedText = (matched, unmatched) => `${count(matched)} of ${plural(matched + unmatched, "command")} paired`;
  // Why there is no Saved beside "Not measured": no command has both timings, or the records carry none.
  function notMeasuredNote(t) {
    if (!t.runs) return NO_MATCH;
    if (t.unpairedRuns) return single ? `no command in this ${noun.one} has both timings` : "no command in view has both timings";
    return project ? `the jobs of ${single || t.runs === 1 ? `this ${noun.run}` : `these ${noun.run}s`} sent no Full and Ran timings` : "these records carry no Full and Ran timings";
  }
  // The pairing line. It stays when nothing is measured, so the commands without both timings are counted
  // and "0 of 6 commands paired" is never hidden behind "Not measured".
  function coverText(t) {
    const parts = [];
    if (t.matched + t.unmatched > 0) parts.push(pairedText(t.matched, t.unmatched));
    if (t.left && !(project && single)) parts.push(`${leftText(t.left)} left out`);
    return parts.join("; ");
  }
  // What became of the jobs, counted one by one and never from time. Attempts published before outcomes were recorded
  // have none to count: with some recorded the line says how many, and with none there is no bar and no zero.
  const jobsIn = (o) => OUTCOMES.reduce((n, k) => n + o[k], 0);
  function recordedText(t) {
    if (single) return "";
    // A project's jobs are counted from their own reports, so only the ones that sent one are here.
    if (project) return `Reported by the jobs of ${t.runs === 1 ? `the 1 ${noun.run}` : `all ${count(t.runs)} ${noun.run}s`} in view.`;
    return t.jobs_recorded === t.runs ? `Recorded in ${t.runs === 1 ? "the 1 run attempt" : `all ${count(t.runs)} run attempts`} in view.`
      : `Recorded in ${count(t.jobs_recorded)} of ${plural(t.runs, "run attempt")}; the others carry no job outcomes and are not counted here.`;
  }
  const NO_OUTCOMES = "Not recorded: no run attempt in view carries job outcomes.";
  function renderJobs(t) {
    const total = jobsIn(t.outcomes);
    const known = t.jobs_recorded > 0;
    byId("jobs-n").textContent = known ? plural(total, "job") : "";
    byId("jobs-bar").replaceChildren(...(known ? [stack(OUTCOMES.map((k) => [k, t.outcomes[k]]), total, "tall")] : []));
    byId("jobs-key").replaceChildren(...(known ? KINDS.map((k) => el("div", null,
      el("dt", null, el("span", { class: `sw k-${k}`, "aria-hidden": "true" }), OUTCOME_TEXT[k]),
      el("dd", { class: "num", data: { outcome: k }, text: count(t.outcomes[k]) }))) : []));
    byId("jobs-cover").textContent = known ? recordedText(t) : !t.runs ? `${capital(NO_MATCH)}.` : single ? "Not recorded: this attempt carries no job outcomes." : NO_OUTCOMES;
  }

  // Beside the name of the comparison: which run attempts it adds up, and that it is gross. The figure over it covers
  // the whole repository's last 30 days, so neither is read as the other.
  function inView(t) {
    if (single || !t.runs) return "";
    const { kept } = view.summary;
    return filtering(view.query) ? `Gross, for the ${count(t.runs)} of ${plural(kept, `kept ${noun.attempt}`)} the filters match`
      : `Gross, for ${t.runs === 1 ? `the 1 kept ${noun.attempt}` : `all ${count(t.runs)} kept ${noun.attempt}s`}, ${span(t.first, t.last)}`;
  }

  // The rows the totals cover: how many attempts, when they started, the filters held, and how far they reach. An
  // attempt published after the service answered is in none of them. A search also looks in branch names, which come
  // from GitHub as the page is read, so an attempt GitHub gave no name for could not be searched.
  function rowsCovered(t) {
    const { kept } = view.summary;
    let lead;
    if (!t.runs) lead = `${capital(NO_MATCH)}. ${plural(kept, noun.attempt)} ${kept === 1 ? "is" : "are"} kept.`;
    else if (filtering(view.query)) lead = `${count(t.runs)} of ${plural(kept, noun.attempt)} match the filters, ${began} ${span(t.first, t.last)} (UTC).`;
    else lead = `${plural(t.runs, noun.attempt)} ${began} ${span(t.first, t.last)} (UTC).`;
    return [
      lead,
      filterStatement(),
      [el("b", { text: "Coverage:" }), view.unlabeled
        ? ` partial for this search. ${plural(view.unlabeled, noun.attempt)} could not be checked by branch name and may be missing here.`
        : ` the whole kept history when this page was read. ${project ? "Jobs that reported" : "Run attempts published"} since are not included.`],
    ];
  }
  // The same statement above every block of totals, so none is read without it.
  function renderCovers(t) {
    for (const host of document.querySelectorAll(".covers")) {
      host.replaceChildren();
      if (!single && view.summary.kept > 0) kids(host, spaced(rowsCovered(t)));
    }
  }
  // The last 30 UTC dates, the dates the README badge counts, applied to the day each attempt started, as the service
  // counted them on its own clock. Only an attempt with a command that has both timings adds to the figure, and the
  // line says how many did and how many were left out, under which filters. A window where none did is not measured:
  // it never reads 0. A measured zero (every paired command ran) does.
  function renderWindow() {
    const box = byId("window");
    box.hidden = Boolean(single) || view.summary.kept === 0;
    if (box.hidden) {
      box.replaceChildren();
      return;
    }
    const { today, last30: t } = view.summary;
    const left = t.runs - t.measured;
    let what;
    if (!t.runs) what = filtering(view.query) ? `${NO_MATCH}.` : `no ${noun.attempt}s ${began}.`;
    else if (!t.measured) what = `not measured, as no command in the ${plural(t.runs, noun.attempt)} has both timings.`;
    else {
      const basis = left ? `${count(t.measured)} of ${plural(t.runs, noun.attempt)}` : plural(t.measured, noun.attempt);
      const out = left ? `; ${left === 1 ? "1 has" : `${count(left)} have`} no command with both timings and ${left === 1 ? "is" : "are"} left out` : "";
      what = [el("span", { id: "window-saved", class: "num", title: exact(t.realized), data: { ms: t.realized }, text: dur(t.realized) }), ` saved, gross, from ${basis}${out}.`];
    }
    // Where the page opens with what the badge shows, that says what the badge measures.
    box.replaceChildren(...[
      el("p", null, el("b", { text: `Last ${WINDOW_DAYS} UTC days` }), `, ${span((today - (WINDOW_DAYS - 1)) * DAY, today * DAY)}: `, what, " ", filterStatement()),
      !project && !badgeKnown()
        ? el("p", { id: "badge-note", text: "The README badge is a different measurement: saved time after Stoop's own overhead is taken off, from Stoop Metrics, over CI jobs only." })
        : null,
    ].filter(Boolean));
  }
  function renderBand(t, days) {
    const shown = Boolean(only) || view.summary.kept > 0;
    byId("tiles").hidden = !shown;
    byId("compare").hidden = !shown;
    // The badge's figure is the large one where there is one, and Saved is then no more than the value of its own bar.
    // On one attempt's page, and from an older service with nothing to say of the badge, Saved leads.
    byId("figure").hidden = !shown || (badgeKnown() && t.measured > 0);
    byId("compare").dataset.state = t.measured ? "paired" : "none";
    byId("compare-scope").textContent = inView(t);
    byId("compare-bars").replaceChildren(...(t.measured ? [pairBars(t.without, t.with, t.planner, { ids: { full: "cmp-full", ran: "cmp-ran" } })] : []));
    const saved = byId("saved");
    saved.textContent = t.measured ? dur(t.realized) : "Not measured";
    saved.classList.toggle("word", !t.measured);
    saved.title = t.measured ? `${exact(t.realized)}: Full minus Ran` : "";
    saved.dataset.ms = t.measured ? String(t.realized) : "";
    byId("saved-note").textContent = t.measured ? (single ? "Saved" : "Saved, gross") : notMeasuredNote(t);
    byId("cmp-pct").textContent = t.measured ? ofFull(t.realized, t.without) : "";
    byId("cmp-cover").textContent = coverText(t);
    byId("cmp-meter").hidden = !t.measured;
    byId("cmp-meter").style.setProperty("--w", `${t.matched + t.unmatched > 0 ? (t.matched / (t.matched + t.unmatched)) * 100 : 0}%`);
    renderJobs(t);
    const cost = byId("cost");
    cost.textContent = costWord(t);
    cost.classList.toggle("word", !t.priced && (t.realized > 0 || t.unknown > 0 || !t.measured));
    cost.title = t.priced ? `${microsText(t.usd)} for ${exact(t.priced)} of priced time` : t.unpriced ? `${exact(t.unpriced)} not priced` : "";
    cost.dataset.micros = String(t.usd);
    // Where Namespace priced any of it there are two estimates, and the overage one leads: it is the big figure, and
    // the prepaid one stands under it. An amount with no runner size recorded is in both as it is, and the note says so.
    const two = Boolean(t.overage);
    if (!project) {
      const over = byId("cost-overage");
      byId("cost-tile").classList.toggle("two", two);
      byId("cost-first").hidden = !two;
      byId("cost-at").hidden = !two;
      over.textContent = two ? money(overageUsd(t)) : "";
      over.title = two ? `${microsText(overageUsd(t))} for ${exact(t.priced)} of priced time` : "";
      over.dataset.micros = two ? String(overageUsd(t)) : "";
      over.classList.toggle("big", two);
      cost.classList.toggle("big", !two);
    } else renderReported(t);
    const kept = two && t.legacy_priced_ms ? `. Both include ${money(t.legacy_usd_micros)} with no runner size recorded, kept as published.` : "";
    byId("cost-note").textContent = `${costNote(t)}${kept}`;
    byId("cost-how").hidden = !t.priced;
    byId("cost-meter").style.setProperty("--w", `${t.realized > 0 ? (t.priced / t.realized) * 100 : 0}%`);
    byId("cost-meter").title = t.realized > 0 ? `Priced: ${share(t.priced, t.realized) ?? "0%"} of Saved` : "";
    const flagged = t.attention;
    const figure = byId("attention");
    figure.textContent = single ? (flagged ? "Check" : t.interrupted ? "Interrupted" : !t.measured ? "Not measured" : "Clear") : t.runs ? count(flagged) : `No ${noun.run}s`;
    figure.classList.toggle("word", Boolean(single) || !t.runs);
    figure.classList.toggle("calm", flagged === 0);
    // Only the causes present are named: runs with evidence gaps and every minute priced are never said
    // to lack a price.
    const causes = t.gappy && t.dark ? `${count(t.gappy)} with evidence gaps, ${count(t.dark)} with no price` : t.gappy ? "evidence gaps" : "Saved with no price";
    byId("attention-note").textContent = project ? timingNote(t) : single
      ? (flagged ? (t.gappy && t.dark ? "evidence gaps, and no runner priced" : t.gappy ? "evidence gaps" : "no runner priced") : t.interrupted ? "partial record from a cancelled attempt" : !t.measured ? "no paired timings to measure" : t.unpricedRuns ? "timed and matched; some of Saved not priced" : "timed, matched and priced throughout")
      : !t.runs ? NO_MATCH : flagged ? `of ${plural(t.runs, "run")}: ${causes}` : t.interrupted ? "no actionable gaps; interrupted attempts are incomplete" : t.left || t.unpairedRuns ? "no actionable gaps; some attempts have no paired timings" : t.unpricedRuns ? "no gaps; some of Saved not priced" : "every run in view timed, matched and priced";
    byId("attention-list").replaceChildren(...attentionItems(t).map((item) => el("li", null, item)));
    renderSpark(days, t);
    let parts;
    if (only) parts = [project ? `${capital(whenText(only))}.` : `Started ${stamp(only.run.started_at, true)} UTC, last updated ${stamp(only.run.updated_at, true)} UTC.`];
    else if (!shown) parts = [project ? `No job of this project has reported in the last 90 days.` : "No run attempts have been published for this repository in the last 90 days."];
    else {
      // Saved is gross: Stoop's own time is left on, not taken off.
      parts = rowsCovered(t);
      if (t.measured) parts.push([el("b", { text: "Gross:" }), " Stoop's own checking, restoring and replay time is not taken off."]);
    }
    if (only && project && !t.measured) parts.push(`${capital(notMeasuredNote(t))}.`);
    // A command without both timings may have run, been stooped, or sat in a job the planner left out.
    // Only its own time is unknown, so only it is left out.
    if (t.unknown) {
      // With nothing measured there is no rest of a run to count.
      const rest = t.measured ? `; the rest of ${t.unknown === 1 ? `its ${noun.run}` : `each ${noun.run}`} still counts` : "";
      parts.push(t.unknown === 1
        ? `1 command without both timings is left out of the totals${rest}.`
        : `${count(t.unknown)} commands without both timings are left out of the totals${rest}.`);
    }
    const scope = byId("scope");
    scope.replaceChildren();
    kids(scope, spaced(parts));
  }

  // ---------- the README badge ----------
  // The first saving on the page is the one the repository's README badge shows: all its CI jobs over 30 UTC days, net
  // of Stoop's own overhead. It is Stoop Metrics' figure, never worked out here from the gross ones, which cover the
  // run attempts in view, and nothing else on the page calls a figure net. It is drawn once, as the page opens, and no
  // filter, order or page asks for it again.
  //   current: Stoop Metrics gave it as the page opened.
  //   none:    it answered, and no CI job has reported. The badge says the same.
  //   dated:   the current one could not be read, or an older service never asked. This is the newest reading a CI
  //            report published, under its date, set smaller, and never called current. Readings overlap one another, so
  //            they are never added together.
  //   missing: the current one could not be read and no kept attempt carries a reading, so there is no figure.
  // From an older service with no reading there is nothing to say, so there is no block, and never a zero.
  const badgeKnown = () => badge !== null && (badge.live !== null || badge.reading !== null);
  // The badge's steps (collector/badge/render.go), so the page and the badge say the same: no net saving at or
  // below zero, under a minute below 60 s, and above that whole minutes, rounded down. Whole-number steps keep the
  // rounding exact across the safe range. A duration comes as its parts, each a number and its unit.
  function badgeSteps(ms) {
    if (ms <= 0) return "No net saving";
    if (ms < 60000) return "Under 1 minute";
    return elapsedParts(ms);
  }
  function renderReading() {
    const box = byId("reading");
    box.hidden = !badgeKnown();
    if (box.hidden) {
      box.replaceChildren();
      return;
    }
    const { live, reading: b } = badge;
    const state = b === null ? (live ? "none" : "missing") : live ? "current" : "dated";
    box.dataset.state = state;
    const day = b && dayOf(b.as_of);
    const at = b && `${stamp(b.as_of, true)} UTC`;
    const when = {
      current: "Current as of ", none: "Read as this page opened", missing: "Not read as this page opened",
      dated: live === null ? "Read on " : "Not current, read on ",
    }[state];
    const steps = b === null ? (live ? "No reports yet" : "Not available") : badgeSteps(b.net_saved_ms);
    const word = typeof steps === "string";
    // How many characters the figure has, for the style to fit it to the room there is.
    const size = { "--n": String(word ? steps.length : steps.map(([n, unit]) => `${n}${unit}`).join(", ").length) };
    const figure = word ? steps : steps.flatMap(([n, unit], i) => [
      ...(i ? [", "] : []), el("span", { class: "part" }, n, el("i", { text: unit })),
    ]);
    const over = b && (state === "current" ? `in the last ${WINDOW_DAYS} UTC days` : `in the ${WINDOW_DAYS} UTC days to ${dayText(day, true)}`);
    // With no run attempt kept there are no filters and no figures under this one to speak of.
    const below = view.summary.kept > 0;
    const jobs = b && `across ${plural(b.jobs, "CI job")} that reported to Stoop Metrics`;
    const whole = `over the whole repository, with Stoop's own overhead taken off.${below ? " The filters below do not change it." : ""}`;
    const why = {
      current: b && `${capital(jobs)} ${span((day - (WINDOW_DAYS - 1)) * DAY, day * DAY)}, ${whole}`,
      none: `Stoop Metrics has no CI job to count for this repository in the last ${WINDOW_DAYS} UTC days. The README badge says the same.`,
      dated: `${live === null ? "" : "The current figure could not be read as this page opened. "}This is the newest reading a CI report here published, ${jobs}, ${whole} The README badge may show another figure.`,
      missing: `The current figure could not be read as this page opened, and no CI report kept here carries an earlier one.${below ? " The figures below do not depend on it." : ""}`,
    }[state];
    box.replaceChildren(
      el("div", { class: "plaque" }, el("h2", { text: "README badge" }), el("p", null, when, at && el("span", { class: "part", text: at }))),
      el("div", { class: "read" },
        el("p", { class: `read-fig${word ? " word" : ""}`, vars: size }, b === null ? figure
          : el("span", { id: "reading-saved", class: "num", title: exact(b.net_saved_ms), data: { ms: b.net_saved_ms } }, figure)),
        b === null ? null : el("p", { class: "read-of", text: b.net_saved_ms > 0 ? `saved, net, ${over}` : over }),
        el("p", { class: "read-why", text: why })));
  }

  // ---------- what the jobs reported themselves ----------
  // Outside GitHub each job also sends a saving of its own: for every command it stooped, the recorded duration less
  // the time spent reusing its pass. Jobs on an older Stoop send it with no Full and Ran beside it, so it covers runs
  // that Saved cannot. It leaves the time Stoop spent on commands that then ran where it is, so it is no more than its
  // name says, and it stands apart from Saved: neither is worked out from the other, and nothing adds them.
  const REPORTED = "as the jobs reported it: the recorded time of each stooped command, less the time spent reusing it";
  function renderReported(t) {
    const figure = byId("reported");
    figure.textContent = t.runs ? dur(t.net_ms) : `No ${noun.run}s`;
    figure.classList.toggle("word", !t.runs);
    figure.title = t.runs ? `${exact(t.net_ms)}, ${REPORTED}` : "";
    figure.dataset.ms = t.runs ? String(t.net_ms) : "";
    byId("reported-note").textContent = t.runs ? `after reuse time, from ${t.jobs === 1 ? "the 1 job" : `all ${count(t.jobs)} jobs`} that reported` : NO_MATCH;
  }
  // Under a run's Saved. A run that saved nothing either way says so once.
  const reportedUnder = (r) => (project && (!measuredOf(r) || savedOf(r) > 0 || r.net_ms > 0)
    ? el("span", { class: "sub", title: `${exact(r.net_ms)}, ${REPORTED}` }, el("span", { class: "num", text: dur(r.net_ms) }), " ", el("span", { class: "by", text: "job-reported" })) : null);
  const reportedLine = (t) => line("Job-reported savings", dur(t.net_ms), "after reuse time; not added to Saved", { title: exact(t.net_ms), data: { metric: "reported-ms" } });
  const reportedFact = (r) => ["Job-reported, after reuse time", dur(r.net_ms)];
  const reportedWords = (ms) => `${dur(ms)} job-reported`;
  const REPORTED_HEADS = ["Job-reported that day", "Job-reported to date"];

  // ---------- the strip: the sections, and the filters when there are any ----------
  const seen = new Map();
  let shownSections = "";
  function mark() {
    // An observer can report once more after signing out has emptied the page.
    const links = [...(byId("section-links")?.querySelectorAll("a") ?? [])];
    const now = links.find((a) => seen.get(a.dataset.section)) ?? null;
    for (const a of links) {
      if (a === now) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  }
  const spy = new IntersectionObserver((entries) => {
    for (const e of entries) seen.set(e.target.id, e.isIntersecting);
    mark();
  }, { rootMargin: "-20% 0px -70% 0px" });
  function renderSections() {
    const list = (single ? SINGLE_SECTIONS : REPORT_SECTIONS).filter(([id]) => {
      const section = byId(id);
      return section !== null && section.closest("[hidden]") === null;
    });
    byId("back").hidden = !single || !base;
    byId("sections").hidden = !single && list.length < 2;
    const key = list.map(([id]) => id).join(" ");
    if (key !== shownSections) {
      shownSections = key;
      byId("section-links").replaceChildren(...list.map(([id, label]) => el("li", null, el("a", { data: { section: id }, href: placeOf(id), text: id === "ledger" ? `${capital(noun.run)}s` : label }))));
      for (const [id] of list) spy.observe(byId(id));
    }
    mark();
  }
  function renderFiltered(t) {
    const box = byId("filtered");
    box.hidden = Boolean(single) || view.summary.kept === 0 || !filtering(view.query);
    if (box.hidden) {
      box.replaceChildren();
      return;
    }
    box.replaceChildren(
      el("p", null, el("b", { text: "Filtered" }), `: ${filterWords(view.query).join(", ")}. ${count(t.runs)} of ${plural(view.summary.kept, noun.attempt)}${view.unlabeled ? ", a partial branch search" : ""}.`),
      el("button", { type: "button", class: "quiet", on: { click: clearFilters } }, "Clear filters"));
  }

  // ---------- filters ----------
  // What there is to choose from is the whole kept history, whatever the filters.
  function renderFilterOptions() {
    const { kept, sources, workflows } = view.summary;
    byId("f-source").replaceChildren(...SOURCES.map(([value]) => el("option", { value, text: `${SOURCE_TEXT[value]} (${count(value === "all" ? kept : sources[value] ?? 0)})` })));
    if (project) return;
    byId("f-workflow").replaceChildren(el("option", { value: "all", text: "All workflows" }),
      ...workflows.map((w) => el("option", { value: String(w.id), text: w.name === null ? `Workflow ${w.id} (name not available)` : clip(w.name) })));
  }
  // A link can name a workflow with no kept run. The choice still shows it, as nothing else would say what was asked.
  function renderWorkflowChoice(id) {
    const field = byId("f-workflow");
    field.querySelector("[data-gone]")?.remove();
    if (![...field.options].some((o) => o.value === id)) field.append(el("option", { value: id, data: { gone: "" }, text: `Workflow ${id} (no kept runs)` }));
    field.value = id;
  }
  function renderCoverage() {
    const { kept } = view.summary;
    byId("coverage").replaceChildren(...spaced([
      `${plural(kept, noun.attempt)} kept, from up to 90 days. The service totals, filters, searches and orders all of them, and lists ${PAGE_SIZE} to a page.`,
      base ? el("a", { href: `${base}/data.json`, download: `${slug}-history.json`, text: `Newest ${noun.run}s as JSON` }) : null,
    ].filter(Boolean)));
  }

  // ---------- the statement ----------
  // One line of the statement: a label, one figure, and a qualifier short enough to read at a glance.
  // How each figure is made is in the method below, once.
  function line(label, amount, why, opts = {}) {
    return el("div", { class: opts.class ?? null },
      el("dt", { text: label }),
      el("dd", { class: "amt", title: opts.title ?? null, vars: opts.vars ?? null, data: opts.data ?? null, text: amount }),
      el("dd", { class: "why", text: why }));
  }
  function renderTally(t) {
    const tally = byId("tally");
    if (!t.runs) {
      tally.replaceChildren();
      return;
    }
    const gaps = t.unknown - (t.interrupted_unknown ?? 0) + t.unverified + t.conflicts;
    const others = [
      [t.partial, "partly read"], [t.unavailable, "with no readable record"], [t.untracked, "not run by Stoop"],
      [t.not_run, "that did not run"], [t.pending, "still running when reported"],
    ].filter(([n]) => n > 0).map(([n, what]) => `${count(n)} ${what}`);
    const cmdParts = [`${count(t.skipped)} stooped`, `${count(t.ran)} ran${t.failed ? ` (${count(t.failed)} failed)` : ""}`];
    if (t.exited_early) cmdParts.push(`${count(t.exited_early)} exited early`);
    if (project) {
      tally.replaceChildren(...projectLines(t, cmdParts));
      return;
    }
    const pricedShare = t.realized > 0 ? (t.priced / t.realized) * 100 : 0;
    tally.replaceChildren(...[
      t.measured ? line("Full", dur(t.without), "command work in full", { class: "cmp", title: exact(t.without), data: { metric: "full-ms" } }) : null,
      t.measured ? line("Ran", dur(t.with), "command work that ran", { class: "cmp", title: exact(t.with), data: { metric: "ran-ms" } }) : null,
      t.measured
        ? line("Saved", dur(t.realized), t.realized === 0 && t.unknown ? "no measured saving" : ofFull(t.realized, t.without),
          { class: "total", title: exact(t.realized), vars: { "--split": `${t.realized > 0 ? (t.post / t.realized) * 100 : 0}%` }, data: { metric: "saved-ms" } })
        : line("Saved", "Not measured", "no Full and Ran timings in view", { class: "total", data: { metric: "saved-ms" } }),
      t.measured ? line("Commands stooped", dur(t.post), "part of Saved", { title: exact(t.post), data: { metric: "stooped-ms" } }) : null,
      t.measured ? line("Jobs not launched", dur(t.planner), "part of Saved", { title: exact(t.planner), data: { metric: "not-launched-ms" } }) : null,
      t.left ? line("Older runs", count(t.left), "no Full and Ran timings; left out", { class: "flag", data: { metric: "left-runs" } }) : null,
      t.overage ? line("Est. cost saved, overage", money(overageUsd(t)), `with Namespace at overage rates; ${costNote(t)}`,
        { class: "cost", title: microsText(overageUsd(t)), vars: { "--priced": `${pricedShare}%` }, data: { metric: "cost-overage-usd-micros", micros: overageUsd(t) } }) : null,
      t.overage ? line("Est. cost saved, prepaid", costWord(t), "with Namespace at prepaid rates, for the same time",
        { title: microsText(t.usd), data: { metric: "cost-usd-micros", micros: t.usd } })
        : line("Estimated cost saved", costWord(t), costNote(t),
          { class: "cost", title: microsText(t.usd), vars: { "--priced": `${pricedShare}%` }, data: { metric: "cost-usd-micros", micros: t.usd } }),
      t.overage && t.legacy_priced_ms ? line("Runner size not recorded", money(t.legacy_usd_micros), "part of both estimates, at its published amount",
        { class: "flag", title: `${microsText(t.legacy_usd_micros)} for ${exact(t.legacy_priced_ms)}`, data: { metric: "legacy-usd-micros", micros: t.legacy_usd_micros } }) : null,
      t.measured ? line("Saved, not priced", dur(t.unpriced), t.unpriced ? "no published rate for these runners" : "every saved minute has a rate",
        { class: t.unpriced ? "flag" : null, title: exact(t.unpriced), data: { metric: "unpriced-ms" } }) : null,
      shadow ? line("Historical shadow estimate", dur(t.projected), `older records only, not added${t.ppriced ? `; ${money(t.pusd)} for ${dur(t.ppriced)} priced, ${dur(t.punpriced)} not` : "; not priced"}`,
        { class: "muted", title: exact(t.projected), data: { metric: "shadow-priced-ms", priced: t.ppriced } }) : null,
      line("Evidence gaps", count(t.gappy), gaps ? `${plural(t.unknown - (t.interrupted_unknown ?? 0), "untimed command")}, ${count(t.unverified)} unverified and ${count(t.conflicts)} conflicting receipts; only that work is left out` : t.gappy ? "incomplete job records need attention" : t.interrupted ? "no actionable timing or receipt gaps; interrupted attempts are incomplete" : t.left || t.unpairedRuns ? "some attempts have no paired timings" : "every command and receipt read was timed and matched",
        { class: t.gappy ? "flag" : null }),
      t.interrupted ? line("Interrupted attempts", count(t.interrupted), `${plural(t.interrupted_unknown ?? 0, "untimed command")}; unfinished timings are unknown and left out of Saved`) : null,
      line("Complete job records", `${count(t.tracked)} of ${count(t.jobs)}`, others.length ? `also ${others.slice(0, 2).join(", ")}` : `recorded job time ${dur(t.runner_ms)}`),
      line("Commands", count(t.commands), `${cmdParts.join(", ")}; lookups ${dur(t.lookup_ms)}`),
    ].filter(Boolean));
  }

  // The same statement for a project. Its Saved is all of one kind, commands stooped, so it is not split. Its jobs are
  // the ones that reported, and what the provider ran or skipped besides is on each run's own page and in no total.
  function projectLines(t, cmdParts) {
    const priced = `${t.realized > 0 ? (t.priced / t.realized) * 100 : 0}%`;
    const runs = `${noun.run}s`;
    return [
      t.measured ? line("Full", dur(t.without), "command work in full", { class: "cmp", title: exact(t.without), data: { metric: "full-ms" } }) : null,
      t.measured ? line("Ran", dur(t.with), "command work that ran", { class: "cmp", title: exact(t.with), data: { metric: "ran-ms" } }) : null,
      t.measured
        ? line("Saved", dur(t.realized), t.realized === 0 && t.unknown ? "no measured saving" : ofFull(t.realized, t.without),
          { class: "total", title: exact(t.realized), vars: { "--split": "100%" }, data: { metric: "saved-ms" } })
        : line("Saved", "Not measured", "no Full and Ran timings in view", { class: "total", data: { metric: "saved-ms" } }),
      reportedLine(t),
      t.left ? line(`${capital(runs)} with no timings`, count(t.left), "their jobs are on an older Stoop; left out of Saved", { data: { metric: "left-runs" } }) : null,
      costs ? line("Estimated cost saved", costWord(t), costNote(t), { class: "cost", title: microsText(t.usd), vars: { "--priced": priced }, data: { metric: "cost-usd-micros", micros: t.usd } }) : null,
      costs && t.measured ? line("Saved, not priced", dur(t.unpriced), t.unpriced ? "by jobs given no rate" : "every saved minute has a rate", { title: exact(t.unpriced), data: { metric: "unpriced-ms" } }) : null,
      line("Evidence gaps", count(t.gappy), t.unknown ? `${plural(t.unknown, "untimed command")}; only that work is left out` : t.left || t.unpairedRuns ? `some ${runs} have no paired timings` : "every command read was timed and matched", { class: t.gappy ? "flag" : null }),
      line("Jobs that reported", count(t.jobs), "each counted once, from its latest report"),
      line("Commands", count(t.commands), cmdParts.join(", ")),
      line("Shared passes used", count(t.shared), "of the stooped commands, on a pass another CI job recorded", { data: { metric: "shared" } }),
      // The same as Ran where every command that ran is paired, so it is a line of its own only where it is not.
      t.command_ms === t.with ? null : line("Time running commands", dur(t.command_ms), "paired or not", { title: exact(t.command_ms), data: { metric: "command-ms" } }),
      line("Stoop's lookups", dur(t.lookup_ms), "in neither Full nor Ran", { title: exact(t.lookup_ms), data: { metric: "lookup-ms" } }),
    ].filter(Boolean);
  }

  // ---------- where the time was saved ----------
  // One breakdown: each line a way into the runs behind it, its share of Saved in view, and
  // any shadow estimate beside it, never added. A line whose runs measured nothing says so, never 0 s.
  function splitTable(caption, head, groups, full, total, label) {
    const max = groups.reduce((m, g) => Math.max(m, g.realized), 0);
    const table = el("table", { class: "split-table" },
      el("caption", { text: caption }),
      el("thead", null, el("tr", null,
        el("th", { scope: "col", text: head }),
        el("th", { scope: "col", class: "n", text: `${capital(noun.one)}s` }),
        costs ? el("th", { scope: "col", class: "n", text: "Est. cost" }) : null,
        el("th", { scope: "col", class: "n", text: "Saved" }))),
      el("tbody", null, groups.map((g) => {
        const notes = [
          g.projected ? el("span", { class: "sub shadowed", title: `Historical shadow estimate, ${exact(g.projected)}: not added to Saved.` }, "historical shadow ", el("span", { class: "dur", text: dur(g.projected) })) : null,
          g.unknown ? el("span", { class: "sub", title: `Left out of Saved: ${plural(g.unknown, "command")} without both timings.${g.measured ? " The rest of these runs still counts." : ""}`, text: `${count(g.unknown)} untimed, left out` }) : null,
        ];
        // A line whose runs measured nothing has neither a cost nor a Saved, so one cell under both says so, never 0 s.
        // Said once, it also leaves the table room on the narrowest screens.
        if (!g.measured) {
          return el("tr", null,
            el("th", { scope: "row" }, label(g)),
            el("td", { class: "n num", text: count(g.runs) }),
            el("td", { class: "n c-cost", colspan: costs ? 2 : null }, el("span", { class: "na", title: "No Full and Ran timings: left out of the totals", text: "Not measured" }), notes));
        }
        const part = share(g.realized, total);
        return el("tr", null,
          el("th", { scope: "row" }, label(g)),
          el("td", { class: "n num", text: count(g.runs) }),
          costs ? el("td", { class: "n c-cost" }, costFigure({ usd: g.usd, over: Object.hasOwn(g, "overage_added") ? g.usd + g.overage_added : null, priced: g.priced, realized: g.realized, unknown: g.unknown, measured: g.measured })) : null,
          el("td", { class: "n" },
            el("span", { class: "num", title: exact(g.realized), text: dur(g.realized) }),
            part ? el("span", { class: "share", text: ` ${part}` }) : null,
            el("span", { class: `mini${g.realized ? "" : " zero"}`, "aria-hidden": "true", vars: { "--w": `${max > 0 ? (g.realized / max) * 100 : 0}%`, "--split": `${g.realized > 0 ? ((g.realized - g.planner) / g.realized) * 100 : 0}%` } }),
            notes));
      })));
    // The service sends the first lines only. The rest sort below them: measured ones saved no more, and then those
    // that measured nothing.
    const rest = full - groups.length;
    return [table, rest > 0 ? el("p", { class: "more-note", text: `${count(rest)} more in view, with less saved or none measured.` }) : null];
  }
  function renderWhere(t) {
    const section = byId("where");
    section.hidden = Boolean(single) || view.summary.kept === 0;
    if (section.hidden) return;
    const s = view.summary;
    const names = workflowNames();
    byId("where-note").textContent = t.runs
      ? `${t.measured ? "" : `Not measured: ${notMeasuredNote(t)}, so no line has a Saved. `}Select a name to show only its ${noun.run}s.${t.overage ? " A cost given once is the same in both estimates." : ""}${shadow ? " Shadow estimates are never added." : ""}`
      : `${capital(NO_MATCH)}, so there is nothing to split.`;
    const fill = (id, parts) => byId(id).replaceChildren(...[parts].flat(Infinity).filter(Boolean));
    fill("by-source", s.by_source.length ? splitTable("By source", "Source", s.by_source, s.group_counts.source, t.realized,
      (g) => drill({ source: g.key }, SOURCE_TEXT[g.key])) : []);
    if (project) {
      renderProjectWhere(s, t, fill);
      return;
    }
    fill("by-workflow", s.by_workflow.length ? splitTable("By workflow", "Workflow", s.by_workflow, s.group_counts.workflow, t.realized,
      (g) => {
        const name = names.get(g.key) ?? null;
        return drill({ workflow: g.key }, name !== null ? clip(name) : na(`Workflow ${g.key}, name not available`));
      }) : []);
    fill("by-pr", s.by_pr.length ? splitTable("Pull requests, with their merge queue runs", "Pull request", s.by_pr, s.group_counts.pr, t.realized, (g) => [
      drill({ q: `#${g.key}` }, `#${g.key}`), " ", external(gh(`pull/${g.key}`), el("span", { class: "vh", text: `Pull request #${g.key} on GitHub` })),
      el("span", { class: "sub", text: g.queue ? `${plural(g.runs - g.queue, "pull request run")}, ${plural(g.queue, "merge queue run")}` : plural(g.runs, "pull request run") }),
    ]) : []);
    // Branch names are read from GitHub with the page and never kept, so this breakdown reaches only the attempts
    // GitHub still named one for, and says how many that is.
    const pushes = s.by_source.some((g) => g.key === "branch");
    const reach = s.labeled === t.runs ? "" : `GitHub gave a branch name for ${count(s.labeled)} of the ${plural(t.runs, "run attempt")} in view, so pushes without one are not on a line here.`;
    fill("by-branch", s.by_branch.length ? [
      splitTable("Branches, from pushes", "Branch", s.by_branch, s.group_counts.branch, t.realized, (g) => drill({ source: "branch", q: g.key }, el("span", { class: "mono", text: clip(g.key) }))),
      reach ? el("p", { class: "more-note", id: "branch-cover", text: reach }) : null,
    ] : pushes ? el("p", { class: "more-note", id: "branch-cover", text: "Branches, from pushes: GitHub gave no branch name for the pushes in view, so they cannot be split by branch." }) : []);
  }

  // The changes and branches of a project. Its jobs name their own branch and change, so nothing is read from the
  // provider for this, and a run none of whose jobs named one is on no line here.
  function renderProjectWhere(s, t, fill) {
    const queued = SOURCE_TEXT.merge_queue.toLowerCase();
    fill("by-pr", s.by_pr.length ? splitTable(`${SOURCE_TEXT.pull_request}${s.by_pr.some((g) => g.queue) ? `, with their ${queued} ${noun.run}s` : ""}`, capital(noun.change), s.by_pr, s.group_counts.pr, t.realized, (g) => [
      drill({ q: `${noun.mark}${g.key}` }, `${noun.mark}${g.key}`),
      project.changes ? [" ", external(changeLink(g.key), el("span", { class: "vh", text: `${capital(noun.change)} ${noun.mark}${g.key} at its source` }))] : null,
      g.queue ? el("span", { class: "sub", text: `${plural(g.runs - g.queue, noun.run)}, and ${count(g.queue)} from the ${queued}` }) : null,
    ]) : []);
    const pushes = s.by_source.find((g) => g.key === "branch")?.runs ?? 0;
    const named = s.by_branch.reduce((n, g) => n + g.runs, 0);
    fill("by-branch", s.by_branch.length ? [
      splitTable("Branches, from pushes", "Branch", s.by_branch, s.group_counts.branch, t.realized, (g) => drill({ source: "branch", q: g.key }, el("span", { class: "mono", text: branchText(g.key) }))),
      s.group_counts.branch === s.by_branch.length && named < pushes ? el("p", { class: "more-note", id: "branch-cover", text: `${plural(pushes - named, noun.run)} from a branch no job named ${pushes - named === 1 ? "is" : "are"} not on a line here.` }) : null,
    ] : []);
  }

  // ---------- charts ----------
  const STEPS = [1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5, 108e5, 216e5, 432e5, 864e5];
  // A scale of round steps, at most this many of them: of time, or of things counted one by one.
  function timeScale(max, lines = 4) {
    let step = STEPS.find((s) => max / s <= lines);
    if (step === undefined) {
      step = 864e5;
      while (max / step > lines) step *= 2;
    }
    return { step, top: Math.max(step, Math.ceil(max / step) * step), text: axisText };
  }
  function countScale(max, lines = 4) {
    let step = 1;
    for (let k = 1; max / step > lines; k += 1) step = [1, 2, 5][k % 3] * 10 ** Math.floor(k / 3);
    return { step, top: Math.max(step, Math.ceil(max / step) * step), text: count };
  }
  function axisText(ms) {
    if (ms === 0) return "0";
    if (ms < 6e4) return `${ms / 1e3} s`;
    if (ms < 36e5) return `${ms / 6e4} m`;
    return `${count(ms / 36e5)} h`;
  }
  // The plane a chart draws on, inside its host: x0 to x1 across, y0 at the top and y1 at the base.
  function frame(host, height = null) {
    const width = Math.max(240, Math.floor(host.clientWidth));
    const h = height ?? (width < 520 ? 210 : 250);
    return { width, height: h, x0: 46, x1: width - 12, y0: 12, y1: h - 28 };
  }
  // The lines and labels of a scale. Returns where a value sits.
  function grid(g, f, { step, top, text }) {
    const y = (v) => f.y1 - (v / top) * (f.y1 - f.y0);
    const nodes = [];
    for (let v = 0; v <= top + step / 2; v += step) {
      nodes.push(sv("line", { class: v === 0 ? "base" : "axis", x1: f.x0, x2: f.x1, y1: y(v), y2: y(v) }));
      nodes.push(sv("text", { class: "tick", x: f.x0 - 8, y: y(v) + 4, "text-anchor": "end", text: text(v) }));
    }
    kids(g, nodes);
    return y;
  }
  // Mixed jobs are drawn as what they are: the colour of jobs that ran, crossed by the colour of stooped ones.
  const mixing = (id) => sv("defs", null, sv("pattern", { id, width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
    sv("rect", { class: "p-ran", width: 5, height: 5 }), sv("rect", { class: "p-stooped", width: 2.2, height: 5 })));
  // One column of jobs by outcome, from the base up in the order of the key. Each part keeps a hair of ground above
  // it, so neighbours never run together.
  function jobColumn(o, x, w, y, mix) {
    const parts = [];
    let under = 0;
    for (const k of OUTCOMES) {
      const n = o[k];
      if (!n) continue;
      const foot = y(under);
      const head = y(under + n);
      const h = foot - head;
      // An outline needs room for itself, so a narrow or a short part is a plain fill.
      const roomy = w >= 6 && h >= 3;
      const inset = roomy && (k === "full" || k === "other") ? 0.5 : 0;
      parts.push(sv("rect", {
        class: `k-${k}${roomy ? "" : " thin"}`, x: (x + inset).toFixed(2), y: (head + (h > 3 ? 1 : 0) + inset).toFixed(2),
        width: Math.max(0.6, w - 2 * inset).toFixed(2), height: Math.max(0.6, h - (h > 3 ? 1 : 0) - 2 * inset).toFixed(2), fill: k === "mixed" ? `url(#${mix})` : null,
      }));
      under += n;
    }
    return parts;
  }
  // "5 ran in full, 3 stooped and 4 not launched", with only the outcomes there were.
  function outcomeWords(o) {
    const parts = OUTCOMES.filter((k) => o[k] > 0).map((k) => `${count(o[k])} ${OUTCOME_SAID[k]}`);
    return parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts[0] ?? "none counted";
  }
  const NOTHING = `No ${noun.attempt}s in view.`;
  function emptyPlot(host, text) {
    host.replaceChildren(el("p", { class: "empty-plot", text }));
  }

  // ---------- over time ----------
  // Under the base: each day when there is room, or else the first, the middle and the last.
  function dayLabels(g, f, lo, hi, x, every) {
    if (every) {
      for (let d = lo; d <= hi; d += 1) kids(g, sv("text", { class: "tick", x: x(d + 0.5), y: f.height - 8, "text-anchor": "middle", text: dayText(d, false) }));
      return;
    }
    const labels = [[lo, "start"], [hi + 1, "end"]];
    if (hi - lo >= 6) labels.splice(1, 0, [Math.round((lo + hi + 1) / 2), "middle"]);
    for (const [d, anchor] of labels) kids(g, sv("text", { class: "tick", x: x(d), y: f.height - 8, "text-anchor": anchor, text: dayText(anchor === "end" ? d - 1 : d, false) }));
  }

  // Jobs by day: each job counted once, whatever time it took. A day whose attempts carry no outcomes has a hollow
  // mark and no column, and one where only some do has both, so neither reads as a day without jobs.
  function renderJobDays(days, t) {
    const host = byId("plot-jobs");
    const readout = byId("readout-jobs");
    readout.textContent = "";
    byId("table-jobs").replaceChildren(...(days.length ? [
      el("thead", null, el("tr", null, ["Day (UTC)", `${capital(noun.attempt)}s`, ...KINDS.map((k) => OUTCOME_TEXT[k])].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", null, days.map(({ day, totals: d }) => el("tr", null,
        el("td", { text: dayText(day, true) }),
        el("td", { class: "num", text: d.jobs_recorded > 0 && d.jobs_recorded < d.runs ? `${count(d.jobs_recorded)} of ${count(d.runs)} recorded` : count(d.runs) }),
        d.jobs_recorded ? KINDS.map((k) => el("td", { class: "num", text: count(d.outcomes[k]) })) : el("td", { colspan: OUTCOMES.length }, na("Not recorded"))))),
    ] : []));
    if (!days.length) return emptyPlot(host, NOTHING);
    if (!t.jobs_recorded) return emptyPlot(host, NO_OUTCOMES);
    const f = frame(host);
    const lo = days[0].day;
    const hi = days[days.length - 1].day;
    const slot = (f.x1 - f.x0) / (hi - lo + 1);
    const w = Math.min(46, Math.max(1, slot > 8 ? slot * 0.7 : slot > 3 ? slot - 1 : slot));
    const x = (d) => f.x0 + (d - lo) * slot;
    const g = sv("g", null, mixing("mix-days"));
    const y = grid(g, f, countScale(Math.max(1, ...days.map((d) => jobsIn(d.totals.outcomes)))));
    const partial = t.jobs_recorded < t.runs;
    const resting = `${capital(span(t.first, t.last))}: ${plural(jobsIn(t.outcomes), "job")}, ${outcomeWords(t.outcomes)}.${partial ? " A hollow mark under a day means some of its run attempts carry no job outcomes." : ""}`;
    readout.textContent = resting;
    for (const { day, totals: d } of days) {
      const at = x(day) + (slot - w) / 2;
      const all = d.jobs_recorded === d.runs;
      const said = `${dayText(day, true)}: ${d.jobs_recorded
        ? `${plural(jobsIn(d.outcomes), "job")} in ${all ? plural(d.runs, noun.attempt) : `the ${count(d.jobs_recorded)} of ${plural(d.runs, "run attempt")} that recorded them`}, ${outcomeWords(d.outcomes)}`
        : `${plural(d.runs, "run attempt")}, with no job outcomes recorded`}.`;
      const column = sv("g", { class: "day", data: { day } },
        sv("rect", { class: "hit", x: x(day), y: f.y0, width: slot, height: f.y1 - f.y0 + 9 }),
        jobColumn(d.outcomes, at, w, y, "mix-days"),
        all ? null : sv("rect", { class: "m-none", x: at, y: f.y1 + 3, width: w, height: 4 }));
      for (const type of ["pointerenter", "pointerdown"]) column.addEventListener(type, () => { readout.textContent = said; });
      column.addEventListener("pointerleave", () => { readout.textContent = resting; });
      kids(g, column);
    }
    dayLabels(g, f, lo, hi, x, slot >= 52);
    host.replaceChildren(sv("svg", {
      viewBox: `0 0 ${f.width} ${f.height}`, width: f.width, height: f.height, role: "img",
      "aria-label": `Jobs by UTC day, by outcome. ${resting}`,
    }, g));
  }

  // Saved to date, by day: command time, with the commands stooped at the base and the jobs not launched above them.
  function renderDays(days, t) {
    const host = byId("plot-days");
    const readout = byId("readout-days");
    const table = byId("table-days");
    readout.textContent = "";
    if (!days.length) {
      table.replaceChildren();
      return emptyPlot(host, NOTHING);
    }
    const lo = days[0].day;
    const hi = days[days.length - 1].day;
    // The running totals at the start and the end of each day some attempt started on: level between them. Each day
    // counts its measured runs too: a day, or the days to date, with none measured is not measured, never 0 s.
    // reported: what a project's jobs reported themselves, which every one of its runs has.
    const points = [{ at: lo, planner: 0, post: 0, shadow: 0, reported: 0, measured: 0, day: null }];
    for (const { day, totals: d } of days) {
      const last = points[points.length - 1];
      if (day > last.at) points.push({ ...last, at: day, day: null });
      points.push({ at: day + 1, planner: last.planner + d.planner, post: last.post + d.post, shadow: last.shadow + d.projected, reported: last.reported + (d.net_ms ?? 0), measured: last.measured + d.measured, day, totals: d });
    }
    const held = points.filter((p) => p.day !== null);
    const unmeasured = () => el("span", { class: "na", text: "Not measured" });
    table.replaceChildren(
      el("thead", null, el("tr", null, ["Day (UTC)", `${capital(noun.attempt)}s`, "Saved that day", "Saved to date", ...(project ? REPORTED_HEADS : []), shadow ? "Historical shadow that day" : null].filter(Boolean).map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", null, held.map((p) => el("tr", null,
        el("td", { text: dayText(p.day, true) }),
        el("td", { class: "num", text: count(p.totals.runs) }),
        el("td", { class: "num" }, p.totals.measured ? dur(p.totals.realized) : unmeasured()),
        el("td", { class: "num" }, p.measured ? dur(p.planner + p.post) : unmeasured()),
        project ? [el("td", { class: "num", text: dur(p.totals.net_ms) }), el("td", { class: "num", text: dur(p.reported) })] : null,
        shadow ? el("td", { class: "num", text: dur(p.totals.projected) }) : null))));
    // With no run in view measured there is no Saved to draw. A historical shadow estimate is a series of its own, kept
    // apart from Saved, so older records that hold one still draw it; with neither, the chart says why it is empty.
    // A project's jobs report a saving whether or not they send timings, so its chart always has that line.
    if (!t.measured && !shadow && !project) return emptyPlot(host, `Not measured: ${notMeasuredNote(t)}.`);
    const end = points[points.length - 1];
    const f = frame(host);
    const g = sv("g");
    const y = grid(g, f, timeScale(Math.max(end.planner + end.post, end.shadow, end.reported, 1)));
    const x = (d) => f.x0 + ((d - lo) / (hi + 1 - lo)) * (f.x1 - f.x0);
    // Saved begins where measuring did, at the start of the first day with a measured run. The days before it have no
    // Saved to draw, which is not a Saved of zero; a measured zero after it is drawn as zero.
    const begun = points.findIndex((p) => p.measured > 0);
    const saved = begun === -1 ? [] : points.slice(begun - 1);
    const area = (lower, upper, cls) => {
      const up = saved.map((p) => `${x(p.at).toFixed(1)},${y(upper(p)).toFixed(1)}`);
      const down = saved.slice().reverse().map((p) => `${x(p.at).toFixed(1)},${y(lower(p)).toFixed(1)}`);
      return sv("polygon", { class: cls, points: [...up, ...down].join(" ") });
    };
    kids(g, [
      saved.length ? area(() => 0, (p) => p.post, "a-post") : null,
      saved.length ? area((p) => p.post, (p) => p.planner + p.post, "a-planner") : null,
      shadow ? sv("polyline", { class: "l-shadow", points: points.map((p) => `${x(p.at).toFixed(1)},${y(p.shadow).toFixed(1)}`).join(" ") }) : null,
      project ? sv("polyline", { class: "l-reported", points: points.map((p) => `${x(p.at).toFixed(1)},${y(p.reported).toFixed(1)}`).join(" ") }) : null,
    ]);
    dayLabels(g, f, lo, hi, x, false);
    const guide = sv("line", { class: "guide", y1: f.y0, y2: f.y1, visibility: "hidden" });
    const dot = sv("circle", { class: "dot", r: 3.5, visibility: "hidden" });
    const total = project
      ? `${t.measured ? `${dur(end.post)} saved, gross` : `Saved is not measured, as ${notMeasuredNote(t)}`}; ${reportedWords(end.reported)}, after reuse time.`
      : t.measured
        ? `${dur(end.planner + end.post)} saved, ${dur(end.post)} in stooped commands and ${dur(end.planner)} in jobs not launched.`
        : `Saved is not measured, as ${notMeasuredNote(t)}.`;
    const resting = `${capital(span(t.first, t.last))}: ${total}${shadow ? ` Historical shadow estimate ${dur(end.shadow)}, not added.` : ""}`;
    readout.textContent = resting;
    const hit = sv("rect", { class: "hit", x: f.x0, y: f.y0, width: f.x1 - f.x0, height: f.y1 - f.y0 });
    const point = (event) => {
      const box = svg.getBoundingClientRect();
      const px = ((event.clientX - box.left) / box.width) * f.width;
      const d = Math.min(hi, Math.max(lo, Math.floor(lo + ((px - f.x0) / (f.x1 - f.x0)) * (hi + 1 - lo))));
      const p = held.findLast((q) => q.day <= d);
      guide.setAttribute("x1", x(d + 1));
      guide.setAttribute("x2", x(d + 1));
      guide.setAttribute("visibility", "visible");
      // The dot marks Saved to date, so a day has one only once a run has been measured: a measured zero sits on the
      // base line, and a day before anything was measured has no point to mark.
      dot.setAttribute("cx", x(d + 1));
      dot.setAttribute("cy", y(p.planner + p.post));
      dot.setAttribute("visibility", p.measured ? "visible" : "hidden");
      const that = p.day !== d ? `No ${noun.attempt}s that day.` : `That day: ${plural(p.totals.runs, noun.attempt)}, ${p.totals.measured ? `${dur(p.totals.realized)} saved` : "none measured"}${project ? `, ${reportedWords(p.totals.net_ms)}` : ""}.`;
      const toDate = project ? `${p.measured ? `${dur(p.post)} saved, gross` : "no Saved measured yet"}; ${reportedWords(p.reported)}`
        : p.measured ? `${dur(p.planner + p.post)} saved (${dur(p.post)} stooped, ${dur(p.planner)} not launched)` : "nothing measured yet";
      readout.textContent = `By the end of ${dayText(d, true)}: ${toDate}${shadow ? `; historical shadow estimate ${dur(p.shadow)}` : ""}. ${that}`;
    };
    hit.addEventListener("pointermove", point);
    hit.addEventListener("pointerdown", point);
    hit.addEventListener("pointerleave", () => {
      guide.setAttribute("visibility", "hidden");
      dot.setAttribute("visibility", "hidden");
      readout.textContent = resting;
    });
    kids(g, [guide, dot, hit]);
    const svg = sv("svg", {
      viewBox: `0 0 ${f.width} ${f.height}`, width: f.width, height: f.height, role: "img",
      "aria-label": `Saved to date, by UTC day. ${resting}`,
    }, g);
    host.replaceChildren(svg);
  }

  function renderTrend(t) {
    const section = byId("trend");
    section.hidden = Boolean(single) || view.summary.kept === 0;
    if (section.hidden) return;
    renderJobDays(view.summary.days, t);
    renderDays(view.summary.days, t);
  }

  // ---------- how the cost adds up ----------
  // Each runner size that priced some of Saved, with its time, its published rate and what they come to. Amounts
  // priced before a record named its runner sizes stay whole on a line of their own, with no size guessed for them,
  // and time no rate covers is listed and never priced. With Namespace time in view there is a column for each of its
  // two rates, overage first, and a line that is the same at both is in both, so each column adds up to its own total.
  function renderPricing(t) {
    const section = byId("pricing");
    section.hidden = !costs || (!only && view.summary.kept === 0);
    if (!project) byId("pricing-note").hidden = section.hidden || !t.overage;
    if (section.hidden) return;
    const host = byId("pricing-sum");
    const none = (text) => host.replaceChildren(el("p", { class: "soft", text }));
    if (!t.runs) return none(`${capital(NO_MATCH)}, so there is nothing to price.`);
    if (!t.measured) return none(`Not measured: ${notMeasuredNote(t)}, so there is no Saved to price.`);
    if (!t.realized) return none(t.unknown ? `No measured saving to price. ${plural(t.unknown, "command")} without both timings ${t.unknown === 1 ? "is" : "are"} left out.` : "Every paired command ran, so there is no saving to price.");
    if (project) {
      host.replaceChildren(projectSum(t));
      return;
    }
    const two = Boolean(t.overage);
    const amount = (micros) => (micros === null ? na("Not priced") : el("span", { class: "num", title: microsText(micros), data: { micros }, text: money(micros) }));
    const sum = (c) => [`${minutesOf(c.realized_ms)} min × ${rateText(c.usd_micros_per_minute)}`, c.usd_micros];
    // On a phone there are no columns, so each figure has the name of its rate before it.
    const rate = (cls, label, figure, how = null) => el("td", { class: `n rate ${cls}` }, el("span", { class: "m-label", text: `${label} ` }), figure, how ? [" ", el("span", { class: "calc", text: how })] : null);
    // One line: a runner, its time, and how that came to what it did (pre), as it was published. over is the same at
    // overage rates, for a Namespace size. Any other line is the same at both.
    const row = (cls, name, note, ms, pre, over = null) => el("tr", { class: two && !over ? `${cls} same` : cls },
      el("th", { scope: "row" }, name, note ? el("span", { class: "sub", text: note }) : null),
      el("td", { class: "n time" }, el("span", { class: "num", title: exact(ms), text: dur(ms) }),
        el("span", { class: "mini", "aria-hidden": "true", vars: { "--w": `${(ms / t.realized) * 100}%`, "--split": "0%" } })),
      two ? [rate("at-overage", over ? "overage" : "both", amount((over ?? pre)[1]), (over ?? pre)[0]), rate("at-prepaid", "prepaid", amount(pre[1]), pre[0])]
        : [el("td", { class: "n calc" }, pre[0]), el("td", { class: "n" }, amount(pre[1]))]);
    const lines = [
      ...t.classes.map((c) => {
        const { name, size = null, overage = null } = RUNNERS[c.class];
        const over = overage && two ? t.overage.classes.find((o) => o.class === c.class) : null;
        return row("size", name, c.usd_micros_per_minute === 0 ? "free for public repositories" : [size, overage && !two ? "prepaid rate" : null].filter(Boolean).join(", "),
          c.realized_ms, sum(c), over && sum(over));
      }),
      t.legacy_priced_ms ? row("legacy", "Runner size not recorded", two ? "older run attempts, at their published amount in both" : single ? "priced when this attempt was published" : "older run attempts, priced when they were published",
        t.legacy_priced_ms, [two ? "as published" : "size and rate not kept", t.legacy_usd_micros]) : null,
      t.unpriced ? row("unpriced", "No published rate", "self-hosted, larger or unrecognised runners", t.unpriced, [two ? null : "not priced", null]) : null,
    ];
    const total = { class: "num", title: microsText(t.usd), data: { metric: "sum-usd-micros", micros: t.usd }, text: costWord(t) };
    host.replaceChildren();
    kids(host, [el("table", { class: `split-table sum-table${two ? " two" : ""}` },
      el("caption", { text: single ? "Saved in this attempt, by runner size" : "Saved in view, by runner size" }),
      el("thead", null, el("tr", null,
        el("th", { scope: "col", text: "Runner" }),
        el("th", { scope: "col", class: "n", text: "Saved" }),
        two ? ["overage", "prepaid"].map((name) => el("th", { scope: "col", class: `n at-${name}` }, "With Namespace ", el("span", { text: `at ${name} rates` })))
          : ["Minutes × rate", "Est. cost"].map((text) => el("th", { scope: "col", class: "n", text })))),
      el("tbody", null, lines),
      el("tfoot", null, el("tr", null,
        el("th", { scope: "row", text: "Total" }),
        el("td", { class: "n time num", title: exact(t.realized), text: dur(t.realized) }),
        two ? [rate("at-overage", "overage", el("span", { class: "num", id: "pricing-overage", title: microsText(overageUsd(t)), data: { metric: "sum-overage-usd-micros", micros: overageUsd(t) }, text: money(overageUsd(t)) })),
          rate("at-prepaid", "prepaid", el("span", total))] : [el("td", { class: "n" }), el("td", { ...total, class: "n num" })]))),
    t.classes.length ? el("p", { class: "more-note", text: `${single ? "Each" : "Each run attempt's"} amount is rounded down to a millionth of a dollar for each runner size${single ? "" : " before they are added up"}, so a line can come to a little less than its minutes times its rate.` }) : null]);
  }

  // What a project's cost adds up from. Each job's part was priced as it was read, at the rate that job was given, so
  // there is one line for what had a rate and one for what had none.
  function projectSum(t) {
    const row = (cls, name, note, ms, figure) => el("tr", { class: cls },
      el("th", { scope: "row" }, name, el("span", { class: "sub", text: note })),
      el("td", { class: "n time" }, el("span", { class: "num", title: exact(ms), text: dur(ms) }),
        el("span", { class: "mini", "aria-hidden": "true", vars: { "--w": `${(ms / t.realized) * 100}%`, "--split": "100%" } })),
      el("td", { class: "n" }, figure));
    const total = (data) => el("span", { class: "num", title: microsText(t.usd), data, text: costWord(t) });
    return el("table", { class: "split-table sum-table" },
      el("caption", { text: single ? `Saved in this ${noun.one}, by whether it has a price` : "Saved in view, by whether it has a price" }),
      el("thead", null, el("tr", null, el("th", { scope: "col", text: "Jobs" }), ["Saved", "Est. cost"].map((text) => el("th", { scope: "col", class: "n", text })))),
      el("tbody", null, [
        t.priced ? row("size", "Given a rate", "each at its own", t.priced, total({ micros: t.usd })) : null,
        t.unpriced ? row("unpriced", "Given no rate", "left unpriced", t.unpriced, na("Not priced")) : null,
      ]),
      el("tfoot", null, el("tr", null, el("th", { scope: "row", text: "Total" }), el("td", { class: "n time num", title: exact(t.realized), text: dur(t.realized) }),
        el("td", { class: "n" }, total({ metric: "sum-usd-micros", micros: t.usd })))));
  }

  // ---------- energy and carbon, from measured Saved and two averages ----------
  // A result line: the figure, then either the formula that made it or why there is none.
  function sumLine(label, result, how, { cls = null, formula = false } = {}) {
    return el("div", { class: cls },
      el("dt", { text: label }),
      el("dd", null, result === null ? null : el("span", { class: "res", text: result }), el("span", { class: result === null ? "none" : formula ? "how formula" : "how", text: how })));
  }
  const kwhOf = (ms) => ((ms / HOUR_MS) * ENERGY_W) / 1000;
  // A scale to picture: how far a typical car goes on the same grams, to two significant figures like the lines above it.
  const milesText = (v) => (v === 0 ? "0\u00a0miles" : v < 0.01 ? "<0.01\u00a0miles" : `about\u00a0${sig(v, 2)}\u00a0${sig(v, 2) === "1" ? "mile" : "miles"}`);
  const massText = (g) => (Number(g.toPrecision(3)) >= 1000 ? `${sig(g / 1000, 3)} kg` : `${sig(g, 3)} g`);
  // Only measured Saved is figured, so the totals above and these move together with the filters.
  // Older runs and commands without both timings add nothing, and say so.
  function renderWorth(t) {
    const section = byId("worth");
    section.hidden = Boolean(single) || view.summary.kept === 0;
    renderPerch(!section.hidden && t.runs > 0);
    if (section.hidden) return;
    const sums = byId("sums");
    if (!t.runs) {
      sums.replaceChildren(sumLine("Saved", null, `No ${noun.attempt}s in view, so there is nothing to estimate.`));
      return;
    }
    const lines = [];
    const left = [t.left ? leftText(t.left) : null, t.unknown ? plural(t.unknown, "untimed command") : null].filter(Boolean);
    const leftOut = left.length ? `; left out: ${left.join(", ")}` : "";
    if (t.measured) {
      const hours = hoursOf(t.realized);
      const energy = kwhOf(t.realized);
      const grams = energy * GRID_G;
      lines.push(
        sumLine("Saved", `${hours}\u00a0h`, `${dur(t.realized)} across ${plural(t.measured, `measured ${noun.run}`)} in view${leftOut}`),
        sumLine("Energy", kwhText(energy), `${hours} h × ${ENERGY_W} W ÷ 1,000`, { formula: true }),
        sumLine("Carbon", co2Text(grams), `${sig(energy, 3)} kWh × ${GRID_G} g CO2e/kWh`, { formula: true }),
        sumLine("Same as driving", milesText(grams / CAR_G), `${massText(grams)} ÷ ${CAR_G} g CO2 a mile from a typical car's tailpipe`, { formula: true }));
    } else {
      // Runs whose commands could not be paired measured nothing, and the commands left without both timings
      // are still named beside it, as they are when other runs were measured. Never 0 h, 0 kWh or 0 g.
      lines.push(
        sumLine("Saved", null, `Not measured: no Full and Ran timings in view${t.unpairedRuns ? leftOut : ""}`),
        sumLine("Energy", null, "Not estimated: no measured Saved in view"),
        sumLine("Carbon", null, "Not estimated: no measured Saved in view"),
        sumLine("Same as driving", null, "Not estimated: no measured Saved in view"));
    }
    if (t.projected > 0) {
      const energy = kwhOf(t.projected);
      lines.push(sumLine("Historical shadow estimate", `${kwhText(energy)} · ${co2Text(energy * GRID_G)}`,
        `The same averages applied to ${hoursOf(t.projected)} h of historical shadow estimate. Not included above.`, { cls: "aside" }));
    }
    sums.replaceChildren(...lines);
  }

  // ---------- the end of the page ----------
  // The page opens on the falcon in the fog and ends on its perch, once it has gone: the same photograph, turned round
  // and closer. The photograph comes once, with the head, and is shown here from there. sizes is how wide the whole of
  // it is drawn, so the picture's own box is the part in view, with none of it hidden past an edge.
  function renderPerch(shown) {
    const perch = byId("perch");
    perch.hidden = !shown;
    if (!shown || perch.firstChild) return;
    const { src } = document.querySelector(".band .plate img");
    perch.append(el("img", { sizes: "120rem", srcset: `${src} 800w`, src, alt: "", width: 800, height: 533 }));
  }

  // ---------- the runs this page lists, drawn ----------
  function runSummary(r) {
    const u = r.run;
    const s = r.savings;
    const ref = u.pr_number !== null ? ` · ${shortChange(u.pr_number)}` : r.branch !== null ? ` · ${branchText(r.branch)}` : "";
    const head = `${stamp(u.started_at, true)} UTC · ${project ? `${project.run} ${shortKey(r.key)}` : `run ${u.id}, attempt ${u.attempt}`}${ref}`;
    const jobs = r.breakdown ? ` ${plural(jobsIn(r.breakdown.jobs), "job")}, ${outcomeWords(r.breakdown.jobs)}.` : " Job outcomes not recorded.";
    const untimed = s.unknown ? `; ${plural(s.unknown, "command")} without both timings, left out` : "";
    const c = cmpOf(r);
    if (project) {
      const measured = c?.matched ? `Full ${dur(c.without_ms)}, Ran ${dur(c.with_ms)}, Saved ${dur(s.realized_ms)}${pricedOf(r) > 0 ? `, est. ${money(usdOf(r))}` : ""}` : "not measured, with no Full and Ran timings";
      return `${head}: ${measured}; ${reportedWords(r.net_ms)}${untimed}.${jobs}`;
    }
    if (!c) return `${head}: an older record with no Full and Ran timings, left out of the totals.${jobs}`;
    if (!c.matched) return `${head}: not measured, as no command has both timings; left out of the totals.${jobs}`;
    const over = overOf(r);
    const priced = pricedOf(r) > 0 ? `, est. ${over === null ? money(usdOf(r)) : `${money(over)} with Namespace at overage rates and ${money(usdOf(r))} at prepaid rates`}` : s.realized_ms ? ", not priced" : "";
    return `${head}: Full ${dur(c.without_ms)}, Ran ${dur(c.with_ms)}, Saved ${dur(s.realized_ms)}${priced} (${dur(s.post_launch_ms)} stooped, ${dur(s.planner_ms)} not launched)${s.projected_ms ? `; historical shadow ${dur(s.projected_ms)}` : ""}${untimed}.${jobs}`;
  }
  // One column for each run the list holds, left to right as the list runs from top to bottom: its jobs above,
  // counted, and its Saved below, in command time, each on a scale of its own. A column opens its run's row.
  function renderRuns() {
    const host = byId("plot-runs");
    const readout = byId("readout-runs");
    const { rows } = view;
    byId("chart-runs").hidden = rows.length === 0;
    if (!rows.length) {
      host.replaceChildren();
      readout.textContent = "";
      return;
    }
    const f = frame(host, 236);
    const jobs = { ...f, y0: 24, y1: 92 };
    const time = { ...f, y0: 128, y1: 206 };
    const g = sv("g", null, mixing("mix-runs"));
    const told = rows.filter((r) => r.breakdown).length;
    const hollow = rows.filter((r) => !measuredOf(r)).length;
    const yj = told ? grid(g, jobs, countScale(Math.max(1, ...rows.map((r) => (r.breakdown ? jobsIn(r.breakdown.jobs) : 0))), 2)) : null;
    const yt = grid(g, time, timeScale(Math.max(1, ...rows.map((r) => Math.max(savedOf(r), r.savings.projected_ms, r.net_ms ?? 0))), 2));
    kids(g, [
      sv("text", { class: "tick lead", x: f.x0, y: jobs.y0 - 9, text: "Jobs" }),
      sv("text", { class: "tick lead", x: f.x0, y: time.y0 - 9, text: "Saved" }),
      // Words drawn in a chart cannot wrap, so these are few, and the line under it says them in full.
      told ? null : sv("text", { class: "tick", x: f.x0, y: (jobs.y0 + jobs.y1) / 2, text: "Not recorded" }),
    ]);
    // A short page keeps its columns the size of a full one's, near enough, and starts at the same side.
    const slot = (f.x1 - f.x0) / Math.max(rows.length, 12);
    const w = Math.min(46, Math.max(1, slot * 0.68));
    const n = rows.length;
    const notes = [
      !told ? `Job outcomes were not recorded for ${n === 1 ? "this run" : "these runs"}.` : told < n ? "A hollow mark above is a run with no job outcomes." : null,
      hollow === n ? "None is measured, so each has a hollow mark below." : hollow ? `A hollow mark below is a ${noun.run} not measured.` : null,
    ].filter(Boolean);
    const resting = `${n === 1 ? `The one ${noun.run} on this page` : `The ${count(n)} ${noun.run}s on this page, left to right as listed`}: jobs above, Saved below. ${notes.map((s) => `${s} `).join("")}Select a column to open its row.`;
    readout.textContent = resting;
    rows.forEach((r, i) => {
      const s = r.savings;
      const k = keyOf(r);
      const x0 = f.x0 + i * slot;
      const x = x0 + (slot - w) / 2;
      const old = !measuredOf(r);
      const foot = yt(0);
      const post = old ? 0 : foot - yt(s.post_launch_ms);
      const both = old ? 0 : foot - yt(s.realized_ms);
      const parts = [
        sv("rect", { class: "hit", x: x0, y: 10, width: slot, height: f.y1 - 2 }),
        r.breakdown ? jobColumn(r.breakdown.jobs, x, w, yj, "mix-runs") : told ? sv("rect", { class: "m-none", x, y: jobs.y1 - 4, width: w, height: 4 }) : null,
        post > 0 ? sv("rect", { class: "a-post", x, y: foot - post, width: w, height: post }) : null,
        both > post ? sv("rect", { class: "a-planner", x, y: foot - both, width: w, height: both - post }) : null,
        s.projected_ms > 0 ? sv("rect", { class: "b-shadow", x, y: yt(s.projected_ms), width: w, height: foot - yt(s.projected_ms) }) : null,
        // A run with no Full and Ran timings, an older record or one with no command that has both
        // timings, draws as a hollow mark at the base: a measured zero draws nothing.
        old ? sv("rect", { class: "m-old", x, y: foot - 3, width: w, height: 3 }) : null,
        // What a project's jobs reported themselves, as a line across its column, whether or not it was measured.
        r.net_ms > 0 ? sv("line", { class: "m-reported", x1: x, x2: x + w, y1: yt(r.net_ms), y2: yt(r.net_ms) }) : null,
        hasGap(r) ? sv("circle", { class: "m-gap", cx: x0 + slot / 2, cy: foot + 7, r: Math.max(1.2, Math.min(3, slot / 3)) }) : null,
      ];
      const column = sv("g", { class: `slot${k === open ? " sel" : ""}`, data: { key: k } }, parts);
      column.addEventListener("pointerenter", () => { readout.textContent = runSummary(r); });
      column.addEventListener("pointerleave", () => { readout.textContent = resting; });
      column.addEventListener("click", () => choose(k, { scroll: true }));
      kids(g, column);
    });
    const dated = view.query.sort === "started";
    const place = (r, side) => (dated ? dayText(dayOf(r.run.started_at), false) : side);
    const first = place(rows[0], "first listed");
    const last = place(rows[n - 1], "last listed");
    kids(g, sv("text", { class: "tick", x: f.x0, y: f.height - 6, "text-anchor": "start", text: first }));
    // The far end is named only where both names fit beside each other, at up to 6.7 px a character.
    if (n > 3 && (first.length + last.length + 2) * 6.7 <= n * slot) kids(g, sv("text", { class: "tick", x: f.x0 + n * slot, y: f.height - 6, "text-anchor": "end", text: last }));
    host.replaceChildren(sv("svg", {
      viewBox: `0 0 ${f.width} ${f.height}`, width: f.width, height: f.height, role: "img",
      "aria-label": `Jobs and Saved for each ${noun.run} listed. ${resting} Every column is also a row in the list.`,
    }, g));
  }

  // ---------- one run attempt: in the run list, and on its own page ----------
  function sourceCell(r, names) {
    const u = r.run;
    if (project) {
      // Under what a run came from: the branch of a change, and the name its provider gave the run where it has one.
      const under = [u.pr_number !== null && r.branch !== null ? branchText(r.branch) : null, r.workflow !== null ? clip(r.workflow) : null].filter((v) => v !== null);
      return [el("span", { class: "lab" }, cameFrom(r)), under.length ? el("span", { class: "sub lab", text: under.join(" · ") }) : null];
    }
    const pr = u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `PR #${u.pr_number}`) : null;
    let main;
    if (u.ref_kind === "pull_request") main = pr ?? ["Pull request ", na("(number not available)")];
    else if (u.ref_kind === "merge_queue") main = ["Merge queue", pr ? [" for ", pr] : null];
    else if (u.ref_kind === "branch") main = r.branch !== null ? el("span", { class: "mono", text: clip(r.branch) }) : na("Branch name not available");
    else if (u.ref_kind === "tag") main = ["Tag ", r.branch !== null ? el("span", { class: "mono", text: clip(r.branch) }) : na("(name not available)")];
    else main = EVENT_TEXT[u.event];
    const wf = workflowOf(r, names);
    const sub = [];
    if (u.ref_kind === "pull_request" && r.branch !== null) sub.push(clip(r.branch), " · ");
    sub.push(wf !== null ? clip(wf) : na(`workflow ${u.workflow_id}, name not available`));
    return [el("span", { class: "lab" }, main), el("span", { class: "sub lab" }, sub)];
  }
  // A cost figure. Dollars when any of Saved has a rate, with a bar of the share priced; "Not priced"
  // for runners without a rate; "Not measured" for an older record, for a run with no paired command, or
  // when nothing measured was saved and some commands lack both timings. A zero estimate is never called free.
  // over: what it comes to at overage rates, or null when no Namespace size priced any of it. With one there are two
  // figures, each behind the name of its rate, overage first. kept: published before runner sizes were recorded, so it
  // stands as it is beside figures that have both.
  function overOf(r) {
    const o = repriced() ? overageOf(r) : null;
    return o === null ? null : usdOf(r) + o.added;
  }
  const costOfRun = (r) => ({
    usd: usdOf(r), over: overOf(r), priced: pricedOf(r), realized: savedOf(r), unknown: r.savings.unknown, measured: measuredOf(r) ? 1 : 0,
    kept: !only && repriced() && pricedOf(r) > 0 && !r.breakdown,
  });
  function costFigure({ usd: usdMicros, over = null, priced, realized, unknown, measured, kept = false }) {
    if (!measured) return el("span", { class: "na", title: "No Full and Ran timings: left out of the totals", text: "Not measured" });
    if (realized === 0) {
      return unknown
        ? el("span", { class: "na", title: `${plural(unknown, "command")} without both timings: no measured saving to price`, text: "Not measured" })
        : el("span", { class: "num soft", title: "Nothing saved", text: money(0) });
    }
    if (priced === 0) return el("span", { class: "na", title: `${exact(realized)} ${project ? "by jobs given no rate" : "with no published rate"}`, text: "Not priced" });
    const part = priced < realized;
    const how = (micros) => `${microsText(micros)} for ${exact(priced)} of priced time${micros === 0 ? ": rounds to $0, a free rate or under a millionth" : ""}${part ? `; ${exact(realized - priced)} not priced` : ""}`;
    const at = (rate, cls, micros) => el("span", { class: cls, title: `With Namespace at ${rate} rates: ${how(micros)}`, data: { micros } },
      el("span", { class: "at", text: rate }), " ", el("span", { class: "num", text: money(micros) }));
    return [
      over === null ? el("span", { class: "num", title: how(usdMicros), text: money(usdMicros) }) : [at("overage", "over", over), " ", at("prepaid", "pre", usdMicros)],
      kept ? el("span", { class: "sub kept", title: "Published before runner sizes were recorded, so it is not priced again at overage rates.", text: "as published" }) : null,
      part ? el("span", { class: "vh", text: ` for ${share(priced, realized)} of Saved` }) : null,
      part ? el("span", { class: "cov", "aria-hidden": "true", vars: { "--w": `${(priced / realized) * 100}%` } }) : null,
    ];
  }
  // A run's command work on the scale of the largest run listed: the whole bar is Full, its pale part is what ran,
  // and the rest is what was stooped and what was never launched.
  function compareCell(r, max) {
    const c = cmpOf(r);
    if (!c || !c.matched) return el("span", { class: "na", title: c ? `No command in this ${noun.one} has both timings` : project ? "Its jobs are on an older Stoop, which sends no Full and Ran timings" : "An older record: no Full and Ran timings", text: c ? "Not paired" : project ? "No timings" : "Older record" });
    const words = `Full ${dur(c.without_ms)}, Ran ${dur(c.with_ms)}`;
    return el("span", { class: "duo", title: `${words}; ${pairedText(c.matched, c.unmatched)}` },
      el("span", { class: "vh", text: words }),
      stack([["full", c.with_ms], ["stooped", r.savings.post_launch_ms], ["not_launched", r.savings.planner_ms]], max));
  }
  function gapsCell(r) {
    const s = r.savings;
    const parts = [];
    if (s.unknown) parts.push(`${count(s.unknown)} untimed`);
    if (s.unverified) parts.push(`${count(s.unverified)} unverified`);
    if (s.conflicts) parts.push(`${count(s.conflicts)} conflicting`);
    const n = unread(r.totals);
    if (n) parts.push(`${count(n)} of ${plural(r.totals.jobs, "job")} not fully read`);
    if (interruptedOf(r)) return el("span", { text: `Interrupted: ${parts.join(" · ")}; unfinished timings left out` });
    return parts.length ? el("span", { text: parts.join(" · ") }) : el("span", { class: "ok", text: "No gaps" });
  }
  const rowId = (k) => `run-${k.replace("/", "-")}`;

  function rowFor(r, cmax, names) {
    const u = r.run;
    const s = r.savings;
    const k = keyOf(r);
    const isOpen = k === open;
    const toggle = el("button", {
      type: "button", class: "toggle", "aria-expanded": String(isOpen), "aria-controls": isOpen ? `${rowId(k)}-detail` : null,
      title: `${iso(u.started_at)}. ${isOpen ? "Close" : "Open"} this ${noun.attempt}.`, data: { key: k },
      on: { click: () => choose(isOpen ? null : k, { focus: k }) },
    }, chevron(), stamp(u.started_at));
    const number = project ? shortKey(k) : String(u.id);
    const there = runLink(r) === null ? null : external(runLink(r), noun.host);
    return el("tr", { class: `run${isOpen ? " open" : ""}`, id: rowId(k), data: { key: k } },
      el("td", { class: "c-when" }, toggle),
      el("td", { class: "c-run" }, el("span", { class: "m-label", text: `${capital(noun.run)} ` }),
        base ? el("a", { class: "mono", href: pageOf(r), title: `The page for ${project ? `${project.run} ${k}` : `run ${u.id}, attempt ${u.attempt}`}`, text: number }) : el("span", { class: "mono", title: project ? k : null, text: number }),
        project ? there && el("span", { class: "sub" }, there) : el("span", { class: "sub" }, `attempt ${u.attempt} · `, there)),
      el("td", { class: "c-source" }, sourceCell(r, names)),
      el("td", { class: "c-result" }, resultOf(r)),
      el("td", { class: "c-cmp" }, compareCell(r, cmax)),
      costs ? el("td", { class: "c-cost" }, el("span", { class: "m-label", text: "Est. cost " }), costFigure(costOfRun(r))) : null,
      el("td", { class: "c-saved" },
        el("span", { class: "m-label", text: "Saved " }),
        measuredOf(r)
          ? el("span", { class: "num", title: project ? `${exact(s.realized_ms)}: Full minus Ran` : `${exact(s.realized_ms)}: ${dur(s.post_launch_ms)} in stooped commands, ${dur(s.planner_ms)} in jobs not launched`, text: dur(s.realized_ms) })
          : el("span", { class: "na", title: cmpOf(r) ? `No command in this ${noun.one} has both timings: left out of the totals` : project ? "Its jobs sent no Full and Ran timings: left out of Saved" : "An older record: its own figure is shown in its details and left out of the totals", text: "Not measured" }),
        reportedUnder(r),
        s.unknown ? el("span", { class: "gapnote", title: `${plural(s.unknown, "command")} without both timings: ${s.unknown === 1 ? "its" : "their"} time is unknown and left out of Saved, and the rest of this ${noun.run} still counts.`, text: `${count(s.unknown)} untimed, left out` }) : null),
      shadow ? el("td", { class: "c-shadow" }, el("span", { class: "m-label", text: "Historical shadow " }), el("span", { class: s.projected_ms ? "num" : "num soft", title: exact(s.projected_ms), text: dur(s.projected_ms) })) : null,
      el("td", { class: "c-gaps" }, gapsCell(r)));
  }

  function facts(title, rows, cls = null) {
    return el("section", { class: cls }, el("h4", { text: title }), el("dl", null, rows.map(([label, value, rowCls]) => el("div", { class: rowCls ?? null }, el("dt", null, label), el("dd", null, value)))));
  }
  // Saved, in its two parts. An older record keeps its own figure here, apart and not counted.
  function avoidedFacts(r) {
    const s = r.savings;
    // A project's Saved is all of one kind, and what its jobs reported themselves stands beside it.
    if (project) return facts("Saved", [["Gross, Full minus Ran", measuredOf(r) ? dur(s.realized_ms) : na("Not measured"), "sum"], reportedFact(r)]);
    const old = !cmpOf(r);
    const aside = [
      s.projected_ms ? ["Historical shadow estimate, not added", dur(s.projected_ms), "aside"] : null,
      s.projected_ms || s.overlap_commands ? ["Counted once, as stooped", count(s.overlap_commands)] : null,
    ];
    // Nothing paired: Saved is not measured, so no zero stands in for it. A measured zero shows 0 s.
    if (!old && !measuredOf(r)) return facts("Saved", [["Total saved", na("Not measured"), "sum"], ...aside].filter(Boolean));
    return facts(old ? "Older measure, not counted" : "Saved", [
      ["Commands stooped", dur(s.post_launch_ms)],
      ["Jobs not launched", dur(s.planner_ms)],
      [old ? "Older figure" : "Total saved", dur(s.realized_ms), old ? "aside" : "sum"],
      ...aside,
    ].filter(Boolean), old ? "old" : null);
  }
  // The cost of one attempt, with a line for each runner size that priced it when its record names them. With a
  // Namespace size among them there are two figures to a line, so each has its time under its name.
  function costFacts(r) {
    if (!costs) return null;
    const c = r.v === 2 ? r.cost : null;
    const s = r.savings;
    const total = costOfRun(r);
    const over = total.over === null ? [] : overageOf(r).classes;
    const size = (x) => {
      const { name } = RUNNERS[x.class];
      const time = { priced: x.realized_ms, realized: x.realized_ms, unknown: 0, measured: 1 };
      return over.length ? [[name, el("span", { class: "sub", text: dur(x.realized_ms) })], costFigure({ ...time, usd: x.usd_micros, over: over.find((o) => o.class === x.class)?.usd_micros })]
        : [name, `${money(x.usd_micros)} for ${dur(x.realized_ms)}`];
    };
    return facts("Estimated cost saved", [
      ["Total", costFigure(total), "sum"],
      ...classesOf(r).map(size),
      pricedOf(r) && !r.breakdown ? ["Runner sizes", na("not recorded")] : null,
      measuredOf(r) ? ["Priced time", dur(pricedOf(r))] : null,
      measuredOf(r) ? ["Saved, not priced", dur(unpricedOf(r))] : null,
      s.projected_ms ? ["Historical shadow, priced", c && c.projected_priced_ms ? `${money(c.projected_usd_micros)} for ${dur(c.projected_priced_ms)}` : "not priced", "aside"] : null,
      s.projected_ms ? ["Historical shadow, not priced", dur(c ? c.projected_unpriced_ms : s.projected_ms), "aside"] : null,
    ].filter(Boolean));
  }
  // Full and Ran for one attempt: the two bars and what they cover.
  function compareFacts(r) {
    const c = cmpOf(r);
    const box = el("section", { class: "cmp-facts" }, el("h4", { text: "Full and Ran" }));
    if (!c || !c.matched) {
      box.append(el("p", { class: "soft", text: c ? `Not measured: no command in this ${noun.one} has both timings.` : project ? "Not measured: its jobs sent no Full and Ran timings." : "Not measured: an older record with no Full and Ran timings." }));
      return box;
    }
    box.append(pairBars(c.without_ms, c.with_ms, r.savings.planner_ms, { small: true }),
      el("p", { class: "cmp-line", text: `${c.without_ms > 0 ? `Saved is ${ofFull(r.savings.realized_ms, c.without_ms)}. ` : ""}${pairedText(c.matched, c.unmatched)}.` }));
    return box;
  }
  // GitHub's planner leaves receipts to check. A project has none, and its untimed commands are counted with the rest.
  function evidenceFacts(s) {
    return project ? null : facts("Evidence", [
      ["Commands without both timings", count(s.unknown)],
      ["Unverified planner receipts", count(s.unverified)],
      ["Conflicting receipts", count(s.conflicts)],
    ]);
  }
  // What became of this attempt's jobs, each counted once. A record without it says so, never five zeros.
  function outcomeFacts(r) {
    const o = r.breakdown?.jobs ?? null;
    if (!o) return el("section", null, el("h4", { text: "Jobs by outcome" }), el("p", { class: "soft", text: "Not recorded: this attempt was published without job outcomes." }));
    const total = jobsIn(o);
    return el("section", null, el("h4", { text: `${project ? "Jobs that reported" : "Jobs by outcome"} (${count(total)})` }), stack(OUTCOMES.map((k) => [k, o[k]]), total, "line"),
      el("dl", null, KINDS.map((k) => el("div", null, el("dt", null, el("span", { class: `sw k-${k}`, "aria-hidden": "true" }), OUTCOME_TEXT[k]), el("dd", { text: count(o[k]) })))));
  }
  // A bar of jobs over the count of each kind, in the same order.
  function jobKinds(kinds) {
    return [el("div", { class: "jobsbar", role: "img", "aria-label": kinds.map(([, label, n]) => `${label}: ${count(n)}`).join(", ") },
      kinds.filter(([, , n]) => n > 0).map(([k, , n]) => el("span", { class: `j-${k}`, vars: { "flex-grow": String(n) } }))),
    el("dl", null, kinds.map(([, label, n]) => el("div", null, el("dt", { text: label }), el("dd", { text: count(n) }))))];
  }
  function jobsFacts(r) {
    if (project) return providerJobs(r);
    const t = r.totals;
    const kinds = [["tracked", "Complete record"], ["partial", "Partly read"], ["unavailable", "No readable record"], ["untracked", "Not run by Stoop"], ["not_run", "Did not run"], ["pending", "Still running when reported"]];
    return el("section", null, el("h4", { text: `Job records (${count(t.jobs)})` }), jobKinds(kinds.map(([k, label]) => [k, label, t[k]])));
  }
  // The whole run as its provider counts it: every job, and not only the ones that ran Stoop. The ones it skipped are
  // its own choice, so they stay here, in no total and no Saved. GitLab and Bitbucket are asked for them as the run's
  // own page opens. Elsewhere there are only the ones a job was set up to read and send while the run was still going.
  function providerJobs(r) {
    const { name, run } = project;
    const j = r.facts?.jobs ?? null;
    const head = `All jobs at ${name}`;
    if (j === null) {
      const later = !only && base && (project.id === "gitlab" || project.id === "bitbucket");
      return el("section", null, el("h4", { text: head }), el("p", { class: "soft", text: later ? `Read on the ${run}'s own page.` : `Not known: ${name} gave this page no jobs for the ${run}.` }));
    }
    const kinds = [["tracked", "Finished, not failed", j.total - j.not_run - j.pending - j.failed], ["failed", "Failed", j.failed], ["partial", "Waiting or running", j.pending], ["not_run", `Skipped by ${name}`, j.not_run]];
    const said = [
      r.snapshot ? `As one of its jobs read them, before the ${run} ended.` : null,
      j.truncated ? "Only some could be read, so there may be more." : null,
    ].filter(Boolean);
    return el("section", null, el("h4", { text: `${head} (${count(j.total)}${j.truncated ? " read" : ""})` }), jobKinds(kinds),
      el("dl", null, el("div", null, el("dt", { text: "Recorded job time" }), el("dd", null, j.runner_ms === null ? na("not known") : el("span", { title: exact(j.runner_ms), text: dur(j.runner_ms) })))),
      said.length ? el("p", { class: "sub", text: said.join(" ") }) : null);
  }
  function commandFacts(r) {
    const t = r.totals;
    if (project) {
      const c = cmpOf(r);
      return facts(`Commands (${count(t.commands)})`, [
        ["Stooped", count(t.skipped)],
        ["Stooped on a shared pass", count(r.shared)],
        ["Ran", count(t.ran)],
        ["Exited early", count(t.exited_early)],
        ["Failed", count(t.failed)],
        ["Without both timings", count(c ? c.unmatched : t.commands)],
        ["Time in commands that ran", dur(t.command_ms)],
        ["Stoop's lookups", dur(t.lookup_ms)],
      ]);
    }
    return facts(`Commands (${count(t.commands)})`, [
      ["Stooped", count(t.skipped)],
      ["Ran", count(t.ran)],
      ["Exited early", count(t.exited_early)],
      ["Failed", count(t.failed)],
      ["Time in commands that ran", dur(t.command_ms)],
      ["Proof lookups", dur(t.lookup_ms)],
      ["Recorded job time", dur(t.runner_ms)],
    ]);
  }
  // Where the attempt came from: its source, branch, workflow and commit, as GitHub reported them when
  // this page was read.
  function contextFacts(r) {
    const u = r.run;
    if (project) return projectContext(r);
    const wf = workflowOf(r, workflowNames());
    const pr = u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `#${u.pr_number}`) : null;
    let source;
    if (u.ref_kind === "pull_request") source = pr ? ["Pull request ", pr] : ["Pull request ", na("(number not available)")];
    else if (u.ref_kind === "merge_queue") source = pr ? ["Merge queue, for pull request ", pr] : "Merge queue";
    else if (u.ref_kind === "branch") source = "Branch push";
    else if (u.ref_kind === "tag") source = "Tag";
    else source = "Other";
    return facts("Where it came from", [
      ["Source", source],
      [u.ref_kind === "tag" ? "Tag" : "Branch", r.branch !== null ? el("span", { class: "mono", text: clip(r.branch) }) : na("not available")],
      ["Workflow", wf !== null ? clip(wf) : na(`${u.workflow_id}, name not available`)],
      ["Event", EVENT_TEXT[u.event]],
      ["Result", el("span", { class: `res-mark ${u.conclusion}`, text: RESULT_TEXT[u.conclusion] })],
      ["Commit", external(gh(`commit/${u.head_sha}`), el("span", { class: "mono", text: u.head_sha.slice(0, 7) }))],
      ["Started (UTC)", stamp(u.started_at, true)],
      ["Last updated (UTC)", stamp(u.updated_at, true)],
    ], "origin");
  }
  // The same for a project's run, as its jobs named it. A commit or branch no job named stays unknown.
  function projectContext(r) {
    const u = r.run;
    const sha = shaOf(r);
    const commit = sha && outside(commitLink(sha), el("span", { class: "mono", text: sha.slice(0, 7) }));
    return facts("Where it came from", [
      ["Source", cameFrom(r)],
      u.ref_kind === "tag" || (u.pr_number === null && r.branch !== null) ? null : ["Branch", r.branch !== null ? el("span", { class: "mono", text: branchText(r.branch) }) : na("not reported")],
      r.workflow !== null ? [`${capital(project.run)} name`, clip(r.workflow)] : null,
      ["Result", resultOf(r)],
      ["Commit", commit ? r.commit_reported ? [commit, el("span", { class: "sub", text: "as a job named it" })] : commit : na("not reported")],
      [`${capital(cmpOf(r) ? began : "first report")} (UTC)`, stamp(u.started_at, true)],
      ["Last report (UTC)", stamp(u.updated_at, true)],
      [`${capital(project.run)} ID`, el("span", { class: "mono", text: r.key })],
    ].filter(Boolean), "origin");
  }
  // Why a project's run lists none of its commands, in place of them.
  function noCommands(r) {
    if (r.detail !== "page") return el("p", { class: "cmd-note", text: `No job of this ${project.run} published its commands.` });
    return el("p", { class: "cmd-note" }, `This ${project.run} has more commands than fit in the list. `, base ? el("a", { href: pageOf(r), text: "Its own page lists them." }) : null);
  }
  function commandTable(r, heading) {
    if (project && r.commands === null) return noCommands(r);
    if (r.commands === null) return el("p", { class: "cmd-note", text: "Command detail was not published for this run attempt." });
    if (!r.commands.length) return el("p", { class: "cmd-note", text: "This run attempt published command detail, and it listed no commands." });
    const paired = r.commands.some(pairOf);
    const weight = (c) => Math.max(c.without_ms ?? 0, c.ms ?? 0, c.prior_ms ?? 0);
    const list = r.commands.slice().sort((a, b) => weight(b) - weight(a) || a.cmd.localeCompare(b.cmd));
    const time = (v) => (v === null ? el("span", { class: "soft", text: "not recorded" }) : el("span", { title: exact(v), text: dur(v) }));
    const top = paired ? Math.max(1, ...list.filter(pairOf).map((c) => c.without_ms)) : 1;
    // With pairs, each command shows the same three figures as the totals; without, what was recorded.
    const head = paired ? ["Command digest", "Outcome", "Full", "Ran", "Saved"] : ["Command digest", "Outcome", "Ran for", "Lookup", "Recorded duration"];
    const cells = (c) => {
      if (!paired) return [el("td", { class: "num" }, time(c.ms)), el("td", { class: "num" }, time(c.lookup_ms)), el("td", { class: "num" }, time(c.prior_ms))];
      const p = pairOf(c);
      if (!p) return [el("td", { class: "num soft", text: "not paired" }), el("td", { class: "num soft", text: "not paired" }), el("td", { class: "num soft", text: "unknown" })];
      return [
        el("td", { class: "num" }, time(p.without_ms)),
        el("td", { class: "num" }, time(p.with_ms)),
        el("td", { class: "num diff" },
          el("span", { title: exact(p.without_ms - p.with_ms), text: dur(p.without_ms - p.with_ms) }),
          stack([["full", p.with_ms], ["stooped", p.without_ms - p.with_ms]], top)),
      ];
    };
    const some = project ? r.detail === "some" ? ` ${plural(r.totals.commands - r.commands.length, "other command")} of this ${project.run} ${r.totals.commands - r.commands.length === 1 ? "is" : "are"} counted above and not listed: not published by ${r.totals.jobs === 1 ? "its job" : "their jobs"}, or past what a report lists.` : ""
      : r.truncated ? " Only the first 1,024 commands were published." : "";
    return el("div", { class: "cmd-table" },
      el(heading, { text: `Command timing (${plural(r.commands.length, "command")})` }),
      el("p", { class: "cmd-note", text: `Digests only; names never reach the report.${paired ? " A command that ran did the same work either way, so its Full and Ran match. Unpaired commands are left out of both." : " A stooped command's recorded duration is its last run."}${some}` }),
      el("div", { class: "scroll" }, el("table", { class: paired ? "paired" : null },
        el("thead", null, el("tr", null, head.map((h) => el("th", { scope: "col", text: h })))),
        el("tbody", null, list.map((c) => el("tr", null,
          el("td", { class: "mono", title: c.cmd, text: c.cmd.slice(0, 12) }),
          el("td", { text: DECISION_TEXT[c.decision] }),
          cells(c)))))));
  }
  function attemptLinks(r, onPage) {
    const u = r.run;
    if (project) {
      const n = u.pr_number;
      const sha = shaOf(r);
      return [
        !onPage && base ? el("a", { class: "page-link", href: pageOf(r), text: `Open this ${project.run}'s page` }) : null,
        runLink(r) !== null ? external(runLink(r), `${capital(project.run)} on ${project.name}`) : null,
        sha && commitLink(sha) ? external(commitLink(sha), "Commit ", el("span", { class: "mono", text: sha.slice(0, 7) }), r.commit_reported ? ", as a job named it" : null) : null,
        n !== null && changeLink(n) ? external(changeLink(n), `${capital(noun.change)} ${noun.mark}${n}`) : null,
        base ? el("a", { href: `${pageOf(r)}/data.json`, download: `${slug}-${project.run}-${r.key}.json`, text: `This ${project.run} as JSON` }) : null,
        onPage && base && n !== null ? el("a", { href: fromReport({ q: `${noun.mark}${n}` }), text: `${capital(project.run)}s for ${noun.change} ${noun.mark}${n}` }) : null,
        onPage && base && sha ? el("a", { href: fromReport({ q: sha }), text: `${capital(project.run)}s of this commit` }) : null,
      ].filter(Boolean);
    }
    return [
      !onPage && base ? el("a", { class: "page-link", href: pageOf(r), text: "Open this attempt's page" }) : null,
      external(gh(`actions/runs/${u.id}/attempts/${u.attempt}`), "Run on GitHub"),
      external(gh(`commit/${u.head_sha}`), "Commit ", el("span", { class: "mono", text: u.head_sha.slice(0, 7) })),
      u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `Pull request #${u.pr_number}`) : null,
      base ? el("a", { href: `${pageOf(r)}/data.json`, download: `${slug}-run-${u.id}-attempt-${u.attempt}.json`, text: "This attempt as JSON" }) : null,
      onPage && base && u.pr_number !== null ? el("a", { href: fromReport({ q: `#${u.pr_number}` }), text: `Runs for pull request #${u.pr_number}` }) : null,
      onPage && base ? el("a", { href: fromReport({ workflow: String(u.workflow_id) }), text: "Runs of this workflow" }) : null,
    ].filter(Boolean);
  }
  // The rest of what an attempt belongs to. The other runs may be on any page, so each is a question for the
  // service across everything kept, with no other filter held.
  function related(r) {
    if (!base) return null;
    const u = r.run;
    const across = (change, text) => el("a", { class: "drill", href: linkTo("ledger", { ...blank(), ...change }), text });
    const block = (links) => el("div", { class: "related" }, el("h4", { text: `Related ${noun.run}s` }), el("p", null, spaced(links.filter(Boolean))));
    if (project) {
      const n = u.pr_number;
      const sha = shaOf(r);
      const links = [
        n !== null ? across({ q: `${noun.mark}${n}` }, `Every kept ${noun.run} of ${noun.change} ${noun.mark}${n}`) : null,
        sha ? across({ q: sha }, `Every kept ${noun.run} of commit ${sha.slice(0, 7)}`) : null,
      ].filter(Boolean);
      return links.length ? block(links) : null;
    }
    return block([
      u.pr_number !== null ? across({ q: `#${u.pr_number}` }, `Every kept run of pull request #${u.pr_number}, merge queue included`) : null,
      across({ q: String(u.id) }, `Every kept attempt of run ${u.id}`),
    ]);
  }
  function detailFor(r) {
    const u = r.run;
    const k = keyOf(r);
    const panel = el("div", { class: "panel" },
      el("h3", { text: titleOf(r) }),
      project ? el("p", { class: "when" }, resultOf(r), ` · ${whenText(r)}`)
        : el("p", { class: "when", text: `${RESULT_TEXT[u.conclusion]} · ${EVENT_TEXT[u.event]} · started ${stamp(u.started_at, true)} UTC · last updated ${stamp(u.updated_at, true)} UTC` }),
      el("ul", { class: "links" }, attemptLinks(r, false).map((a) => el("li", null, a))),
      compareFacts(r),
      el("div", { class: "facts" }, avoidedFacts(r), outcomeFacts(r), costFacts(r), evidenceFacts(r.savings), jobsFacts(r), commandFacts(r)),
      related(r),
      commandTable(r, "h4"));
    return el("tr", { class: "detail", id: `${rowId(k)}-detail` }, el("td", { colspan: String(7 + Number(costs) + Number(shadow)) }, panel));
  }
  function renderAttempt() {
    byId("attempt").hidden = only === null;
    if (!only) return;
    const r = only;
    byId("attempt-body").replaceChildren(
      el("div", { class: "block", id: "attempt-summary" },
        el("h3", { text: "Summary" }),
        el("ul", { class: "links" }, attemptLinks(r, true).map((a) => el("li", null, a))),
        el("div", { class: "facts" }, avoidedFacts(r), costFacts(r), evidenceFacts(r.savings), contextFacts(r))),
      el("div", { class: "block", id: "attempt-jobs" },
        el("h3", { text: "Jobs and commands" }),
        el("div", { class: "facts" }, outcomeFacts(r), jobsFacts(r), commandFacts(r))),
      el("div", { class: "block", id: "attempt-commands" }, commandTable(r, "h3")));
  }

  // ---------- the run list: one page of it, as the service ordered it ----------
  // The list is a table while its columns fit the screen. Where they do not, it keeps their headings and sets each run
  // on two lines under them, so no figure is out of sight to the side. What fits depends on the runs, and on the
  // reader's faces and text size, so it is measured here and not guessed from the width of the screen.
  function fitRuns() {
    const runs = byId("runs");
    const box = byId("ledger-list");
    // As a table the list is shorter. Its box keeps its height while it is measured, since a browser may pull a reader
    // near the end of a page back up as soon as the page is shorter.
    box.style.minHeight = `${box.offsetHeight}px`;
    runs.classList.remove("tiers");
    runs.classList.toggle("tiers", runs.getBoundingClientRect().right > document.documentElement.clientWidth + 0.5);
    box.style.minHeight = "";
  }
  function renderLedger() {
    const section = byId("ledger");
    section.hidden = Boolean(single) || view.summary.kept === 0;
    if (section.hidden) return;
    const { rows, query, unlabeled } = view;
    const names = workflowNames();
    const max = rows.reduce((m, r) => Math.max(m, cmpOf(r)?.without_ms ?? 0), 0);
    const frag = document.createDocumentFragment();
    for (const r of rows) {
      frag.append(rowFor(r, max, names));
      if (keyOf(r) === open) frag.append(detailFor(r));
    }
    byId("rows").replaceChildren(frag);
    byId("ledger-list").hidden = rows.length === 0;
    byId("runs").classList.toggle("two", repriced());
    if (rows.length) fitRuns();
    for (const th of document.querySelectorAll("#runs th")) {
      const button = th.querySelector(".sort");
      if (!button) continue;
      th.setAttribute("aria-sort", button.dataset.sort === query.sort ? (query.dir === "desc" ? "descending" : "ascending") : "none");
    }
    // Nothing listed: no attempt matches, or an older link pointed past the oldest one still kept.
    const past = rows.length === 0 && view.summary.all.runs > 0;
    const empty = byId("empty");
    empty.hidden = rows.length > 0;
    empty.replaceChildren(...(rows.length ? [] : past ? [
      el("p", { text: `This is the end of the kept history: the link that opened this page points past the oldest ${noun.attempt}.` }),
      el("a", { class: "drill", href: linkTo("ledger", { ...drawn(), page: 1 }), text: `Show the newest ${noun.run}s` }),
    ] : [
      el("p", { text: `${capital(NO_MATCH)}.` }),
      el("button", { type: "button", class: "quiet", on: { click: clearFilters } }, "Clear filters"),
    ]));
    const partial = byId("partial");
    partial.hidden = unlabeled === 0;
    partial.replaceChildren(...(unlabeled ? [el("b", { text: "Partial branch search." }),
      ` A search also looks in branch names, which GitHub gives the page as it is read. It gave none for ${plural(unlabeled, "run attempt")}, so ${unlabeled === 1 ? "it" : "any of them"} may match and not be listed or counted here. ${unlabeled === 1 ? "Its report is" : "Their reports are"} kept, and count again when the search is cleared.`] : []));
    const note = byId("ledger-note");
    const order = `${query.sort} ${query.dir}`;
    note.textContent = rows.length ? `${rangeText()}, ${((repriced() ? COST_ORDER[order] : undefined) ?? ORDER_TEXT[order]).replace("runs", `${noun.run}s`)}. Open a row for its ${costs ? "jobs, commands and cost" : "jobs and commands"}.`
      : past ? `None of the ${count(view.summary.all.runs)} ${noun.attempt}s in view is listed here.` : `No ${noun.run}s to list.`;
    // The runs above an older link's place are on the same page, which no step leads to when it is the only one.
    if (rows.length && startOf() > (view.page - 1) * PAGE_SIZE) {
      kids(note, [` The link that opened this report starts the list part way down page ${count(view.page)}. `,
        el("a", { class: "drill", href: linkTo("ledger", drawn()), text: "Show the whole page" })]);
    }
  }

  // The pages of the run list, above it and below it. Each step is a link that names its page, so it opens in a new
  // tab and Back undoes it, and it asks the service for that page alone.
  function pagesShown(page, pages) {
    const near = new Set([1, page - 1, page, page + 1, pages]);
    if (pages <= 7) for (let p = 1; p <= pages; p += 1) near.add(p);
    return [...near].filter((p) => p >= 1 && p <= pages).sort((a, b) => a - b);
  }
  function renderPager() {
    const { page, pages } = view;
    const to = (p) => linkTo("ledger", { ...drawn(), page: p });
    const step = (go, label, p) => (p >= 1 && p <= pages
      ? el("a", { class: "step", href: to(p), rel: go === "next" ? "next" : "prev", data: { go }, text: label })
      : el("span", { class: "step off", text: label }));
    for (const id of ["pager", "pager-end"]) {
      const host = byId(id);
      host.hidden = pages < 2;
      if (host.hidden) {
        host.replaceChildren();
        continue;
      }
      let last = 0;
      const items = pagesShown(page, pages).flatMap((p) => {
        const gap = p > last + 1 ? [el("li", { class: "skip-pages", "aria-hidden": "true", text: "…" })] : [];
        last = p;
        // An older link lists part of its page, so the page's own number is still a way to the whole of it.
        const here = p === page;
        const name = [el("span", { class: "vh", text: "Page " }), count(p)];
        return [...gap, el("li", null, here && !placed() ? el("span", { class: "page", "aria-current": "page" }, name)
          : el("a", { class: "page", href: to(p), "aria-current": here ? "page" : null, data: { go: `page-${p}` } }, name))];
      });
      host.replaceChildren(step("previous", "Previous", page - 1), el("ol", null, items), el("span", { class: "page-of", text: `Page ${count(page)} of ${count(pages)}` }), step("next", "Next", page + 1));
    }
  }

  function choose(k, { focus = null, scroll = false } = {}) {
    open = k;
    renderLedger();
    for (const g of document.querySelectorAll("#plot-runs .slot")) g.classList.toggle("sel", g.dataset.key === k);
    const target = focus ?? k;
    if (target === null) return;
    const row = byId(rowId(target));
    if (!row) return;
    if (scroll) row.scrollIntoView({ block: "center", behavior: calm() ? "auto" : "smooth" });
    row.querySelector(".toggle")?.focus({ preventScroll: true });
  }

  // ---------- keyboard focus across a redraw ----------
  // An answer redraws the report behind a reader who may be on one of its links or buttons, and the nodes drawn
  // again are new ones. The control that had focus is found again inside the nearest block that keeps its id (a row,
  // a breakdown, the strip): by the step it takes through the pages, by the filter it adds, or by its kind, its
  // address and its class, and by its place among the controls that look the same. A control in the run list or the
  // strip that is no longer drawn hands focus to the line that names the runs listed, or to the section in view,
  // never to another control that happens to sit there. A control that is not redrawn is never touched.
  const lookOf = (node) => (node.dataset.go ? `go|${node.dataset.go}` : node.dataset.narrows ? `narrows|${node.dataset.narrows}`
    : `${node.localName}|${node.getAttribute("href") ?? ""}|${node.getAttribute("class") ?? ""}`);
  const alike = (home, node) => [...home.querySelectorAll(node.localName)].filter((x) => lookOf(x) === lookOf(node));
  const isDrawn = (node) => node.isConnected && node.getClientRects().length > 0;
  let redrawing = false;
  function keepFocus(draw) {
    if (redrawing) return draw();
    const at = document.activeElement;
    const inside = at !== null && at !== document.body && byId("main").contains(at);
    const home = inside && !at.id ? at.parentElement.closest("[id]") : null;
    const nth = home ? alike(home, at).indexOf(at) : -1;
    const area = inside ? at.closest("#strip, #ledger")?.id ?? null : null;
    redrawing = true;
    try {
      draw();
    } finally {
      redrawing = false;
    }
    if (!inside || isDrawn(at)) return;
    const now = home ? byId(home.id) : null;
    const twin = now ? alike(now, at)[nth] ?? null : null;
    const links = byId("section-links");
    const rest = area === "strip" ? links.querySelector('a[aria-current="true"]') ?? links.querySelector("a") : area === "ledger" ? byId("ledger-note") : null;
    (twin && isDrawn(twin) ? twin : rest)?.focus({ preventScroll: true });
  }

  // ---------- everything ----------
  // The runs are drawn apart from the figures over them, so a change of page or order touches nothing else.
  function drawRuns() {
    renderLedger();
    renderPager();
    renderRuns();
  }
  function drawAll() {
    const t = only ? totalsOf(only) : view.summary.all;
    const has = Boolean(only) || view.summary.kept > 0;
    if (project) noteCosts(t);
    shadow = t.projected > 0;
    for (const node of document.querySelectorAll("[data-shadow]")) node.hidden = !shadow;
    byId("runs").classList.toggle("with-shadow", shadow);
    byId("nothing").hidden = has;
    byId("overview").hidden = Boolean(only) || !has;
    byId("statement").hidden = !has;
    // A copy of the page read from somewhere else has no service to ask.
    byId("filters").hidden = Boolean(only) || !has || !base;
    renderBand(t, only ? [] : view.summary.days);
    renderWindow();
    renderCovers(t);
    if (!only) {
      renderFilterOptions();
      renderCoverage();
      renderTally(t);
    }
    renderFiltered(t);
    renderWhere(t);
    renderTrend(t);
    renderAttempt();
    renderPricing(t);
    renderWorth(t);
    if (only) byId("ledger").hidden = true;
    else drawRuns();
    renderSections();
  }

  if (!single) {
    const field = byId("f-query");
    const search = () => {
      typing = false;
      pick({ q: tidy(field.value) });
      syncForm();
    };
    const form = byId("filters");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      search();
    });
    form.addEventListener("reset", (event) => {
      event.preventDefault();
      clearFilters();
    });
    // Typing asks for nothing: a search is asked for with Enter or its button, or taken off with the field's own cross.
    field.addEventListener("input", () => {
      typing = true;
      markForm();
    });
    field.addEventListener("search", () => {
      if (field.value === "" && heading().q !== "") search();
    });
    byId("f-source").addEventListener("change", (event) => pick({ source: event.target.value }));
    if (!project) byId("f-workflow").addEventListener("change", (event) => pick({ workflow: event.target.value }));
    byId("f-gaps").addEventListener("change", (event) => pick({ gaps: event.target.checked }));
    byId("f-unpriced").addEventListener("change", (event) => pick({ unpriced: event.target.checked }));
    for (const button of document.querySelectorAll("#runs .sort")) {
      button.addEventListener("click", () => {
        const { sort, dir } = heading();
        const key = button.dataset.sort;
        pick({ sort: key, dir: key === sort && dir === "desc" ? "asc" : "desc" }, "ledger");
      });
    }
    // A link into the page is followed by the browser, which makes the history entry, and arrive answers it. One to
    // the address already held makes neither, so it is followed here: it asks again after a failure, and moves.
    byId("main").addEventListener("click", (event) => {
      const link = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null;
      if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      followed = link.matches(".drill, .pager a") ? link : null;
      if (link.getAttribute("href") !== location.hash) return;
      event.preventDefault();
      const at = readHash();
      if (at.want) ask(at.want);
      if (at.section) lead(at.section);
      landing = asked === null ? "" : at.section;
      if (asked === null) followed = null;
    });
  }

  if (mode === "private" && base) {
    const out = byId("signout");
    const failed = el("span", { class: "soft", role: "status" });
    out.after(failed);
    out.hidden = false;
    out.addEventListener("click", async () => {
      out.disabled = true;
      failed.textContent = "";
      let done = false;
      try {
        const response = await fetch("/auth/logout", { method: "POST", credentials: "same-origin", referrerPolicy: "same-origin", redirect: "manual", cache: "no-store" });
        done = response.type === "opaqueredirect" || response.ok;
      } catch {
        done = false;
      }
      if (done) {
        gone = true;
        stopper?.abort();
        watch.disconnect();
        spy.disconnect();
        fit.disconnect();
        list.disconnect();
        view = null;
        badge = null;
        // The address can hold a search, so it goes with the report.
        history.replaceState(null, "", location.pathname);
        byId("stoop-data")?.remove();
        byId("perch").remove();
        byId("main").replaceChildren(el("p", { class: "fatal notice", role: "status" }, "You are signed out, and this page no longer holds the report. ",
          el("a", { href: signInLink(), text: "Sign in again" })));
        out.hidden = true;
        return;
      }
      out.disabled = false;
      failed.textContent = "Signing out did not work. Try again.";
    });
  }

  const fit = new ResizeObserver(measureStrip);
  fit.observe(byId("strip"));

  // Charts are drawn to the width they have, so a change of width draws them again.
  const widths = { "plot-jobs": 0, "plot-runs": 0 };
  const measureCharts = () => Object.keys(widths).filter((id) => {
    const was = widths[id];
    widths[id] = byId(id)?.clientWidth ?? 0;
    return widths[id] > 0 && widths[id] !== was;
  });
  const watch = new ResizeObserver(() => {
    if (gone || single) return;
    const changed = measureCharts();
    if (changed.includes("plot-jobs")) renderTrend(view.summary.all);
    if (changed.includes("plot-runs")) renderRuns();
  });

  // The run list is fitted again when the room for it, or what it needs, is another size. The room is the screen's, not
  // the list's own box, which keeps its width while the margins beside it shrink. Fitting can change both sizes itself,
  // so it waits for the next frame, and settles there: fitted twice, it comes out the same.
  const list = new ResizeObserver(() => requestAnimationFrame(() => {
    if (!gone && !byId("ledger-list").closest("[hidden]")) fitRuns();
  }));

  // The first answer came with the page, so nothing is asked for unless the address names a choice of its own.
  const start = readHash();
  renderHeading();
  renderReading();
  drawAll();
  showState();
  measureCharts();
  for (const id of Object.keys(widths)) watch.observe(byId(id));
  for (const id of ["main", "runs"]) list.observe(byId(id));
  history.replaceState(entry(single ? null : start.want ?? drawn(), !single && start.want === null && placed()), "");
  window.addEventListener("popstate", arrive);
  window.addEventListener("hashchange", arrive);
  if (start.section) requestAnimationFrame(() => show(start.section));
  if (!single && start.want) {
    ask(start.want);
    landing = asked === null ? "" : start.section;
  }
})();
