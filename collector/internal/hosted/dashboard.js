"use strict";
// stoop reports. The first page of history arrives in the page's own JSON island; older pages come
// from the same path's data.json, loaded on their own one request at a time. Everything is drawn with
// DOM and SVG nodes, never markup strings, and every page of data is checked against the closed record
// shape before it is used. The page's fragment ("#ledger?source=merge_queue") holds the section in view
// and the filters, so a drilldown is a link the browser's Back button undoes; the fragment never leaves
// the browser.
(() => {
  const SCHEMA = "stoop.hosted.history/1";
  const MAX_ROWS = 100;
  const MAX_MS = 4320000000000;
  const MAX_COUNT = 1000000;
  const MAX_ID = Number.MAX_SAFE_INTEGER;
  const RUN_CHART_LIMIT = 200;
  const TOP = 8;
  const HOUR_MS = 3600000;
  const DAY = 86400;
  // After the first page, older pages load on their own, one request at a time, up to this many of them.
  const AUTO_PAGES = 25;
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
  // runner and the published rates (src/report/price.rs). Only totals arrive: no labels, groups or names.
  const ROW_KEYS_V2 = [...ROW_KEYS, "cost"];
  const COST_KEYS = ["rates", "usd_micros", "priced_ms", "unpriced_ms", "projected_usd_micros", "projected_priced_ms", "projected_unpriced_ms"];
  // Version 2 records may also carry Full (without_ms) and Stooped (with_ms) command work, summed over the
  // commands that have both timings, and each published command may carry its own pair.
  const COMPARE_KEYS = ["without_ms", "with_ms", "matched", "unmatched"];
  const PAIR_KEYS = ["without_ms", "with_ms"];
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
  const REPO = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
  const SHA = /^[0-9a-f]{40}$/;
  const DIGEST = /^[0-9a-f]{32}$/;
  // The page's own path: owner and repository, behind "/github" (in any case) when the owner's name is
  // one the service keeps for itself, then a run attempt for a run page.
  const PAGE = /^(\/[Gg][Ii][Tt][Hh][Uu][Bb])?\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/runs\/([0-9]+)\/attempts\/([0-9]+))?$/;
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
  const ENERGY_W = 5.4;
  const GRID_G = 460;

  const EVENT_TEXT = {
    push: "Push", pull_request: "Pull request", pull_request_target: "Pull request target", merge_group: "Merge group",
    schedule: "Schedule", workflow_dispatch: "Manual dispatch", other: "Other event",
  };
  const RESULT_TEXT = {
    success: "Succeeded", failure: "Failed", cancelled: "Cancelled", timed_out: "Timed out", skipped: "Run skipped",
    neutral: "Neutral", action_required: "Action required", startup_failure: "Startup failure", other: "Other",
  };
  const DECISION_TEXT = { run: "Ran", skip: "Skipped", early: "Exited early", unknown: "Unknown" };
  const SOURCES = [
    ["all", "All sources"], ["pull_request", "Pull requests"], ["merge_queue", "Merge queue"],
    ["branch", "Branches"], ["tag", "Tags"], ["other", "Other"],
  ];
  const HISTORY_SECTIONS = [["overview", "Overview"], ["where", "Where"], ["trend", "Over time"], ["ledger", "Runs"], ["worth", "Energy"], ["method", "How it's counted"]];
  const SINGLE_SECTIONS = [["attempt-summary", "Summary"], ["attempt-jobs", "Jobs and commands"], ["attempt-commands", "Command timing"], ["method", "How it's counted"]];

  // ---------- the record shape ----------
  const isInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
  const isObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  const exactly = (o, keys) => isObject(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
  const isLabel = (v) => v === null || (typeof v === "string" && v.length <= 4096);

  // A cost holds whole numbers that split each saved time into priced and not priced, with no more
  // than ten millionths of a dollar for each priced millisecond (60 cents a minute): a sanity bound.
  function validCost(c, s) {
    if (!exactly(c, COST_KEYS) || typeof c.rates !== "string" || !RATES.test(c.rates)) return false;
    if (![c.priced_ms, c.unpriced_ms, c.projected_priced_ms, c.projected_unpriced_ms].every((v) => isInt(v, 0, MAX_MS)) ||
      !isInt(c.usd_micros, 0, MAX_ID) || !isInt(c.projected_usd_micros, 0, MAX_ID)) return false;
    const fits = (usd, priced, unpriced, total) => priced + unpriced === total && (priced > 0 || usd === 0) && usd <= priced * 10;
    return fits(c.usd_micros, c.priced_ms, c.unpriced_ms, s.realized_ms) && fits(c.projected_usd_micros, c.projected_priced_ms, c.projected_unpriced_ms, s.projected_ms);
  }

  // Full (without_ms) is the command work a run would have done in full; Stooped (with_ms) is the work
  // that actually ran. Unpaired work is excluded from both sides, so a zero count holds zero on both;
  // Stooped never exceeds Full, and Saved, the run's realized time, is exactly the difference.
  function validComparison(c, s) {
    return exactly(c, COMPARE_KEYS) && isInt(c.without_ms, 0, MAX_MS) && isInt(c.with_ms, 0, MAX_MS) &&
      isInt(c.matched, 0, MAX_COUNT) && isInt(c.unmatched, 0, MAX_COUNT) && (c.matched > 0 || (c.without_ms === 0 && c.with_ms === 0)) &&
      c.with_ms <= c.without_ms && s.realized_ms === c.without_ms - c.with_ms;
  }
  // One command's pair: a command that ran did the same work either way, a skip did none of it, and an
  // early exit did part of it.
  const validPair = (c) => (c.decision === "run" ? c.with_ms === c.without_ms : c.decision === "skip" ? c.with_ms === 0 : c.decision === "early" ? c.with_ms <= c.without_ms : false);
  // A reading is never null, never partial and never more than its three numbers.
  const validSnapshot = (b) => exactly(b, SNAPSHOT_KEYS) && isInt(b.as_of, 1, MAX_AS_OF) && isInt(b.jobs, 1, MAX_ID) && isInt(b.net_saved_ms, -MAX_ID, MAX_ID);

  function validRow(r, mode) {
    const v2 = isObject(r) && r.v === 2;
    const compared = v2 && Object.hasOwn(r, "comparison");
    const read = v2 && Object.hasOwn(r, "badge_snapshot");
    const keys = v2 ? [...ROW_KEYS_V2, ...(compared ? ["comparison"] : []), ...(read ? ["badge_snapshot"] : [])] : ROW_KEYS;
    if (!exactly(r, keys) || (r.v !== 1 && !v2) || r.mode !== mode || typeof r.truncated !== "boolean" || !isLabel(r.branch) || !isLabel(r.workflow)) return false;
    const u = r.run;
    const t = r.totals;
    const s = r.savings;
    if (!exactly(u, RUN_KEYS) || !isInt(u.id, 1, MAX_ID) || !isInt(u.attempt, 1, 10000) || !isInt(u.workflow_id, 1, MAX_ID) ||
      typeof u.head_sha !== "string" || !SHA.test(u.head_sha) || !EVENTS.includes(u.event) || !REFS.includes(u.ref_kind) ||
      !CONCLUSIONS.includes(u.conclusion) || !(u.pr_number === null || isInt(u.pr_number, 1, MAX_ID)) ||
      !isInt(u.started_at, 0, MAX_ID) || !isInt(u.updated_at, u.started_at, MAX_ID)) return false;
    if (!exactly(t, TOTAL_KEYS) || !isInt(t.jobs, 0, 10000) || !COUNTS.every((k) => isInt(t[k], 0, MAX_COUNT)) || !TIMES.every((k) => isInt(t[k], 0, MAX_MS))) return false;
    if (t.tracked + t.partial + t.unavailable + t.untracked + t.not_run + t.pending !== t.jobs ||
      t.skipped + t.ran + t.exited_early > t.commands || t.failed > t.commands) return false;
    if (!exactly(s, [...SAVING_TIMES, ...SAVING_COUNTS]) || !SAVING_TIMES.every((k) => isInt(s[k], 0, MAX_MS)) || !SAVING_COUNTS.every((k) => isInt(s[k], 0, MAX_COUNT))) return false;
    if (s.realized_ms !== s.planner_ms + s.post_launch_ms || (s.post_launch_ms > 0 && t.skipped + t.exited_early === 0)) return false;
    if (v2 && !validCost(r.cost, s)) return false;
    if (compared && !validComparison(r.comparison, s)) return false;
    if (read && !validSnapshot(r.badge_snapshot)) return false;
    if (r.commands === null) return !r.truncated;
    if (!Array.isArray(r.commands) || r.commands.length > 1024 || (r.truncated && r.commands.length !== 1024)) return false;
    // A command carries both timings of its pair or neither, and only in a version 2 record.
    return r.commands.every((c) => {
      const paired = v2 && Object.hasOwn(c, "without_ms");
      return exactly(c, paired ? [...COMMAND_KEYS, ...PAIR_KEYS] : COMMAND_KEYS) && typeof c.cmd === "string" && DIGEST.test(c.cmd) && DECISIONS.includes(c.decision) &&
        [c.ms, c.lookup_ms, c.prior_ms].every((v) => v === null || isInt(v, 0, MAX_MS)) && (!paired || (PAIR_KEYS.every((k) => isInt(c[k], 0, MAX_MS)) && validPair(c)));
    });
  }

  function validHistory(h, repo, mode) {
    return exactly(h, ["schema", "repo", "mode", "rows", "next"]) && h.schema === SCHEMA &&
      typeof h.repo === "string" && REPO.test(h.repo) && (repo === null || h.repo.toLowerCase() === repo.toLowerCase()) &&
      (h.mode === "public" || h.mode === "private") && (mode === null || h.mode === mode) &&
      Array.isArray(h.rows) && h.rows.length <= MAX_ROWS &&
      (h.next === null || (typeof h.next === "string" && h.next.length > 0 && h.next.length <= 1024)) &&
      h.rows.every((r) => validRow(r, h.mode));
  }

  // ---------- words and numbers ----------
  const numbers = new Intl.NumberFormat("en-US");
  const count = (n) => numbers.format(n);
  const plural = (n, one, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`;
  const decimal = (v, digits) => new Intl.NumberFormat("en-US", { maximumFractionDigits: digits }).format(v);
  const sig = (v, digits) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: digits }).format(v);
  const exact = (ms) => `${count(ms)} ms`;
  function dur(ms) {
    if (ms === 0) return "0 s";
    if (ms < 1000) return `${ms} ms`;
    if (ms < 10000) return `${(Math.floor(ms / 100) / 10).toFixed(1)} s`;
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s} s`;
    if (s < 3600) return s % 60 ? `${Math.floor(s / 60)} m ${s % 60} s` : `${s / 60} m`;
    const m = Math.round(s / 60);
    return m % 60 ? `${count(Math.floor(m / 60))} h ${m % 60} m` : `${count(m / 60)} h`;
  }
  // Under a hundredth of an hour, three significant figures, so a positive time never reads as 0 h.
  const hoursOf = (ms) => (ms > 0 && ms < 36000 ? sig(ms / HOUR_MS, 3) : decimal(ms / HOUR_MS, 4));
  const usd = (v) => new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: v > 0 && v < 1 ? 4 : 2 }).format(v);
  // Millionths of a dollar, as dollars: cents from a dollar up, finer below so a small figure is not 0.
  // A positive estimate never shows as zero: under a hundredth of a cent reads as less than that.
  const money = (micros) => (micros > 0 && micros < 100 ? "<$0.0001" : usd(micros / 1e6));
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
  const na = (text) => el("span", { class: "na", text });
  // The parts sit in a flex row; the spaces between them only matter to readers of the text.
  const spaced = (parts) => parts.flatMap((part, i) => (i ? [" ", part] : [part]));

  // ---------- the page's data ----------
  const where = PAGE.exec(location.pathname.replace(/\/+$/, ""));
  let first = null;
  try {
    first = JSON.parse(byId("stoop-data")?.textContent ?? "");
  } catch {
    first = null;
  }
  if (!validHistory(first, where ? `${where[2]}/${where[3]}` : null, null)) {
    const main = byId("main");
    main.replaceChildren(el("p", { class: "fatal", role: "alert", text: "This report's data did not match the expected format, so nothing is shown." }));
    return;
  }
  const repo = first.repo;
  const mode = first.mode;
  // base: the history page's path exactly as the service served this page, prefix and case included.
  const base = where ? `${where[1] ?? ""}/${where[2]}/${where[3]}` : null;
  const single = where && where[4] !== undefined ? `${Number(where[4])}/${Number(where[5])}` : null;
  const slug = repo.replace("/", "-");
  const gh = (path) => `https://github.com/${repo}/${path}`;
  const pageOf = (u) => `${base}/runs/${u.id}/attempts/${u.attempt}`;
  const store = new Map();
  const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
  let next = first.next;
  // stale: the service refused the cursor for older history (400), so the rows held stay as they are
  // until the reader starts again from the newest page.
  let stale = false;
  let loading = false;
  let loadError = null;
  // capped: loading on its own stopped at AUTO_PAGES pages with older ones left, and the page says so.
  let capped = false;
  let open = null;
  let order = { key: "started", dir: -1 };
  const blank = () => ({ source: "all", workflow: "all", query: "", gaps: false, unpriced: false });
  const filter = blank();
  let current = { rows: [], t: null };
  // shadow: a run in view carries a shadow estimate. That planner setting is gone, so the estimate
  // is shown only for older records that hold one, apart from every total, and never offered.
  let shadow = false;

  function add(rows) {
    for (const r of rows) {
      const k = keyOf(r);
      const held = store.get(k);
      if (!held || r.run.updated_at >= held.run.updated_at) store.set(k, r);
    }
  }
  add(first.rows);

  const chrono = (a, b) => a.run.started_at - b.run.started_at || a.run.attempt - b.run.attempt || a.run.id - b.run.id;
  const unread = (t) => t.partial + t.unavailable + t.pending;
  const hasGap = (r) => r.savings.unknown + r.savings.unverified + r.savings.conflicts + unread(r.totals) > 0;
  // Compared: a version 2 record with its Full and Stooped comparison. Measured: a compared record whose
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

  function workflowNames() {
    const names = new Map();
    for (const r of [...store.values()].sort(chrono).reverse()) {
      if (r.workflow !== null && !names.has(r.run.workflow_id)) names.set(r.run.workflow_id, r.workflow);
    }
    return names;
  }
  const workflowOf = (r, names) => r.workflow ?? names.get(r.run.workflow_id) ?? null;

  function matches(r) {
    if (filter.source !== "all" && r.run.ref_kind !== filter.source) return false;
    if (filter.workflow !== "all" && String(r.run.workflow_id) !== filter.workflow) return false;
    if (filter.gaps && !hasGap(r)) return false;
    if (filter.unpriced && !unpricedOf(r)) return false;
    const q = filter.query.trim().toLowerCase().replace(/^#/, "");
    if (q === "") return true;
    if (/^[0-9]+$/.test(q) && (String(r.run.pr_number) === q || String(r.run.id) === q)) return true;
    if (/^[0-9a-f]{4,40}$/.test(q) && r.run.head_sha.startsWith(q)) return true;
    return r.branch !== null && r.branch.toLowerCase().includes(q);
  }
  const filtering = () => filter.source !== "all" || filter.workflow !== "all" || filter.query.trim() !== "" || filter.gaps || filter.unpriced;
  // The filters held now, in words. The strip names them, and so does every statement of what a total covers.
  function filterWords() {
    const what = [];
    if (filter.source !== "all") what.push(SOURCES.find(([v]) => v === filter.source)[1]);
    if (filter.workflow !== "all") {
      const name = workflowNames().get(Number(filter.workflow));
      what.push(name === undefined ? `workflow ${filter.workflow}` : `workflow ${clip(name)}`);
    }
    if (filter.query.trim() !== "") what.push(`“${clip(filter.query.trim())}”`);
    if (filter.gaps) what.push("with evidence gaps");
    if (filter.unpriced) what.push("with time not priced");
    return what;
  }
  // "Filters: Pull requests, workflow CI." or "No filters: all branches and workflows."
  function filterStatement() {
    const words = filterWords();
    return [el("b", { text: words.length ? "Filters:" : "No filters:" }), ` ${words.length ? `${words.join(", ")}.` : "all branches and workflows."}`];
  }

  function sum(rows) {
    const t = {
      runs: rows.length, realized: 0, planner: 0, post: 0, projected: 0, overlap: 0, unknown: 0, unverified: 0, conflicts: 0, jobs: 0, first: null, last: null,
      usd: 0, priced: 0, unpriced: 0, pusd: 0, ppriced: 0, punpriced: 0, gappy: 0, unpricedRuns: 0, dark: 0, attention: 0,
      without: 0, with: 0, matched: 0, unmatched: 0, measured: 0, unpairedRuns: 0, left: 0,
    };
    for (const k of [...COUNTS, ...TIMES]) t[k] = 0;
    for (const r of rows) {
      const s = r.savings;
      const c = cmpOf(r);
      if (c) {
        // The commands without both timings are counted in every compared run, so none hides them.
        t.unmatched += c.unmatched;
        if (c.matched > 0) {
          t.measured += 1;
          t.realized += s.realized_ms;
          t.planner += s.planner_ms;
          t.post += s.post_launch_ms;
          t.without += c.without_ms;
          t.with += c.with_ms;
          t.matched += c.matched;
          t.usd += r.cost.usd_micros;
          t.priced += r.cost.priced_ms;
          t.unpriced += r.cost.unpriced_ms;
        } else t.unpairedRuns += 1;
      } else t.left += 1;
      // Historical shadow estimates stay apart: priced only where a version 2 record priced them.
      t.projected += s.projected_ms;
      t.pusd += r.v === 2 ? r.cost.projected_usd_micros : 0;
      t.ppriced += r.v === 2 ? r.cost.projected_priced_ms : 0;
      t.punpriced += r.v === 2 ? r.cost.projected_unpriced_ms : s.projected_ms;
      t.overlap += s.overlap_commands;
      t.unknown += s.unknown;
      t.unverified += s.unverified;
      t.conflicts += s.conflicts;
      t.jobs += r.totals.jobs;
      // Needs attention: evidence gaps, or saved time with no rate at all. A run partly priced (one
      // self-hosted job, say) is routine and shows in the cost's coverage instead.
      const gap = hasGap(r);
      const dark = savedOf(r) > 0 && pricedOf(r) === 0;
      if (gap) t.gappy += 1;
      if (unpricedOf(r) > 0) t.unpricedRuns += 1;
      if (dark) t.dark += 1;
      if (gap || dark) t.attention += 1;
      for (const k of [...COUNTS, ...TIMES]) t[k] += r.totals[k];
      const at = r.run.started_at;
      if (t.first === null || at < t.first) t.first = at;
      if (t.last === null || at > t.last) t.last = at;
    }
    return t;
  }

  // ---------- the fragment: which section, and which filters ----------
  const isFilter = (f) => isObject(f) && SOURCES.some(([v]) => v === f.source) && (f.workflow === "all" || /^[0-9]{1,16}$/.test(f.workflow)) &&
    typeof f.query === "string" && f.query.length <= 200 && typeof f.gaps === "boolean" && typeof f.unpriced === "boolean";
  const sameFilter = (a, b) => a.source === b.source && a.workflow === b.workflow && a.query === b.query && a.gaps === b.gaps && a.unpriced === b.unpriced;
  // "#ledger?source=merge_queue&q=%23107": the part before "?" names a section, the rest the filters.
  // A fragment without "?" only moves to its section and leaves the filters as they are.
  function readHash() {
    const raw = location.hash.slice(1);
    const at = raw.indexOf("?");
    const section = at === -1 ? raw : raw.slice(0, at);
    const out = { section: /^[a-z][a-z-]{0,31}$/.test(section) ? section : "", filter: null };
    if (at === -1) return out;
    const params = new URLSearchParams(raw.slice(at + 1));
    const f = blank();
    const source = params.get("source");
    if (SOURCES.some(([v]) => v === source)) f.source = source;
    const workflow = params.get("workflow") ?? "";
    if (/^[0-9]{1,16}$/.test(workflow)) f.workflow = workflow;
    f.query = (params.get("q") ?? "").slice(0, 200);
    f.gaps = params.get("gaps") === "1";
    f.unpriced = params.get("unpriced") === "1";
    out.filter = f;
    return out;
  }
  function hashFor(section, f) {
    const params = new URLSearchParams();
    if (f.source !== "all") params.set("source", f.source);
    if (f.workflow !== "all") params.set("workflow", f.workflow);
    if (f.query.trim() !== "") params.set("q", f.query.trim());
    if (f.gaps) params.set("gaps", "1");
    if (f.unpriced) params.set("unpriced", "1");
    const p = params.toString();
    return `#${section}${p ? `?${p}` : ""}`;
  }
  // Each history entry keeps the filters it was made with, so Back returns to them.
  function keep(url) {
    const state = { stoop: 1, filter: { ...filter } };
    if (url === undefined) history.replaceState(state, "");
    else history.replaceState(state, "", url);
  }
  // A link that shows only some of the runs: the filters held now, with these changed.
  const drill = (change, ...label) => el("a", { class: "drill", href: hashFor("ledger", { ...filter, ...change }) }, ...label);
  // The same, from a run page, into the history.
  const fromHistory = (change) => `${base}${hashFor("ledger", { ...blank(), ...change })}`;

  // The strip's height, for the sections to stop below it.
  const measureStrip = () => {
    const strip = byId("sections");
    if (strip) document.documentElement.style.setProperty("--strip-h", `${Math.ceil(strip.getBoundingClientRect().height)}px`);
  };
  function show(id) {
    const target = byId(id);
    if (!target || target.closest("[hidden]")) return;
    measureStrip();
    target.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }
  // A link into the page makes a new entry with no state of its own: its fragment says what to show,
  // and the page moves to its section. Back and Forward return to entries that kept their filters, and
  // the browser puts the scroll back where the reader left it.
  let gone = false;
  function arrive() {
    if (gone) return;
    const at = readHash();
    const held = history.state?.stoop === 1 && isFilter(history.state.filter) ? history.state.filter : null;
    const want = held ?? at.filter;
    if (!single && want && !sameFilter(want, filter)) applyFilter(want);
    keep();
    if (!held && at.section) show(at.section);
  }
  function applyFilter(f) {
    Object.assign(filter, f);
    renderFilterOptions();
    byId("f-query").value = filter.query;
    byId("f-gaps").checked = filter.gaps;
    byId("f-unpriced").checked = filter.unpriced;
    renderAll();
  }
  // A filter set with the form: everything follows, and the address keeps it for sharing.
  function changed() {
    renderAll();
    const section = readHash().section || "overview";
    const hash = filtering() ? hashFor(section, filter) : location.hash ? `#${section}` : "";
    keep(`${location.pathname}${location.search}${hash}`);
  }
  function clearFilters() {
    Object.assign(filter, blank());
    byId("f-source").value = "all";
    byId("f-workflow").value = "all";
    byId("f-query").value = "";
    byId("f-gaps").checked = false;
    byId("f-unpriced").checked = false;
    changed();
  }

  // ---------- the head: what this page is about ----------
  function renderHeading() {
    const crumb = byId("crumb-repo");
    if (!single) {
      crumb.setAttribute("aria-current", "page");
      return;
    }
    const [id, attempt] = single.split("/");
    const name = `Run ${id}, attempt ${attempt}`;
    document.title = `${name} · ${repo} · stoop reports`;
    byId("title").textContent = name;
    const run = byId("crumb-run");
    run.hidden = false;
    run.replaceChildren(el("span", { "aria-current": "page", text: `Run ${id} · attempt ${attempt}` }));
    byId("lede").textContent = `One run attempt in ${repo}: its command work in full against the work that ran.`;
    const r = store.get(single) ?? null;
    if (!r) return;
    const u = r.run;
    const wf = workflowOf(r, workflowNames());
    const pr = u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `pull request #${u.pr_number}`) : null;
    let source;
    if (u.ref_kind === "pull_request") source = pr ? ["Pull request run for ", pr] : ["Pull request run, ", na("number not available")];
    else if (u.ref_kind === "merge_queue") source = pr ? ["Merge queue run for ", pr] : "Merge queue run";
    else if (u.ref_kind === "branch") source = r.branch !== null ? ["Push to ", el("span", { class: "mono", text: clip(r.branch) })] : ["Push, ", na("branch name not available")];
    else if (u.ref_kind === "tag") source = r.branch !== null ? ["Tag ", el("span", { class: "mono", text: clip(r.branch) })] : ["Tag, ", na("name not available")];
    else source = EVENT_TEXT[u.event];
    const context = byId("context");
    context.hidden = false;
    context.replaceChildren(
      el("li", null, el("span", { class: `res-mark ${u.conclusion}`, text: RESULT_TEXT[u.conclusion] })),
      el("li", null, source),
      el("li", null, wf !== null ? `Workflow ${clip(wf)}` : na(`workflow ${u.workflow_id}, name not available`)));
  }

  // ---------- the band: the total and exactly what it covers ----------
  // The cost tile's qualifier. An estimate of zero cannot be told apart from a free rate, so it is
  // never called free; work with no measurement is never called nothing saved.
  function costNote(t) {
    if (!t.measured) return "no Full and Stooped timings in view";
    if (!t.realized) return t.unknown ? "no measured saving to price" : "nothing saved in view";
    if (!t.priced) return "no published rate for these runners";
    const part = t.unpriced ? `for ${share(t.priced, t.realized)} of Saved` : "";
    if (!t.usd) return `${part ? `${part}; ` : ""}rounds to $0, a free rate or under a millionth`;
    return part ? `${part}; the rest is not priced` : "an estimate at published rates, not a bill";
  }
  function costWord(t) {
    if (t.priced) return money(t.usd);
    if (!t.measured || (!t.realized && t.unknown)) return "Not measured";
    return t.realized ? "Not priced" : money(0);
  }
  function attentionItems(t) {
    const items = [];
    if (t.gappy) items.push(single ? el("span", { text: "Evidence gaps in this attempt" }) : drill({ gaps: true }, `${plural(t.gappy, "run")} with evidence gaps`));
    if (t.unpricedRuns) {
      const what = single ? `${dur(t.unpriced)} of Saved not priced` : `${dur(t.unpriced)} not priced, in ${plural(t.unpricedRuns, "run")}`;
      items.push(single ? el("span", { text: what }) : drill({ unpriced: true }, what));
    }
    if (!single && next !== null && !stale) items.push(el("span", { class: "soft", text: "Older runs not loaded yet" }));
    return items;
  }
  // A small bar for each UTC day in view: when Saved accrued, at a glance.
  function renderSpark(rows, t) {
    const host = byId("spark");
    if (single || !t.measured) {
      host.replaceChildren();
      return;
    }
    const lo = dayOf(t.first);
    const days = Math.min(90, dayOf(t.last) - lo + 1);
    const start = dayOf(t.last) - days + 1;
    const per = new Array(days).fill(0);
    for (const r of rows) {
      const d = dayOf(r.run.started_at) - start;
      if (d >= 0) per[d] += savedOf(r);
    }
    const top = Math.max(1, ...per);
    const W = 240;
    const H = 30;
    const slot = W / days;
    host.replaceChildren(sv("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none" },
      per.map((v, i) => (v ? sv("rect", { x: (i * slot + slot * 0.12).toFixed(2), y: (H - Math.max(1.5, (v / top) * H)).toFixed(2), width: Math.max(0.8, slot * 0.76).toFixed(2), height: Math.max(1.5, (v / top) * H).toFixed(2) }) : null))));
  }
  // Two bars on one zero and one scale: Full, the command work in full, and Stooped, the work that ran.
  // The dashed span past the end of Stooped is Saved.
  function pairBars(full, stooped, { ids = {}, small = false } = {}) {
    const top = Math.max(full, stooped, 1);
    // A positive time always leaves a sliver, so a small Stooped figure is still drawn.
    const w = (v) => `${v > 0 ? Math.max(0.6, (v / top) * 100) : 0}%`;
    const row = (cls, label, v, id, extra) => el("div", { class: `pr ${cls}` },
      el("span", { class: "pl", text: label }),
      el("span", { class: "pt", "aria-hidden": "true" }, el("span", { class: "pf", vars: { "--w": w(v) } }), extra),
      el("span", { class: "pval num", id: id ?? null, title: exact(v), data: { ms: v }, text: dur(v) }));
    const gap = full > stooped ? el("span", { class: "gain", vars: { "--a": w(stooped), "--b": w(full) } }) : null;
    return el("div", { class: `pair${small ? " small" : ""}` },
      row("wo", "Full", full, ids.full, null),
      row("wi", "Stooped", stooped, ids.stooped, gap));
  }
  const ofFull = (saved, full) => (full > 0 ? `${pct(saved, full)} of Full` : "");
  const pairedText = (matched, unmatched) => `${count(matched)} of ${plural(matched + unmatched, "command")} paired`;
  // Why there is no Saved beside "Not measured": no command has both timings, or the records carry none.
  function notMeasuredNote(t) {
    if (t.unpairedRuns) return single ? "no command in this attempt has both timings" : "no command in view has both timings";
    return t.left ? "these records carry no Full and Stooped timings" : "";
  }
  // The pairing line. It stays when nothing is measured, so the commands without both timings are counted
  // and "0 of 6 commands paired" is never hidden behind "Not measured".
  function coverText(t) {
    const parts = [];
    if (t.matched + t.unmatched > 0) parts.push(pairedText(t.matched, t.unmatched));
    if (t.left) parts.push(`${plural(t.left, single ? "older record" : "older run")} left out`);
    return parts.join("; ");
  }
  // The rows the totals cover: how many attempts, when they started, the filters held, and how far back the
  // pages were loaded. Reaching the oldest page is not a promise of every attempt: each page is read on its
  // own, after the last sort key of the one before, so an attempt published while the pages load, or after
  // this page opened, may be in none of them. The totals add up the attempts loaded and say no more.
  function rowsCovered(rows, t) {
    const all = store.size;
    let lead;
    if (!rows.length) lead = `No loaded run attempt matches the filters. ${plural(all, "run attempt")} ${all === 1 ? "is" : "are"} loaded.`;
    else if (filtering()) lead = `${count(rows.length)} of ${plural(all, "loaded run attempt")} match the filters, started ${span(t.first, t.last)} (UTC).`;
    else lead = `${plural(rows.length, "run attempt")} started ${span(t.first, t.last)} (UTC).`;
    return [
      lead,
      filterStatement(),
      [el("b", { text: "Coverage:" }), ` ${next === null ? "loaded to the oldest page; attempts published since this page opened may not be included." : "partial: older attempts not loaded."}`],
    ];
  }
  // The same statement above every block of totals, so none is read without it.
  function renderCovers(rows, t) {
    for (const host of document.querySelectorAll(".covers")) {
      host.replaceChildren();
      if (!single && store.size > 0) kids(host, spaced(rowsCovered(rows, t)));
    }
  }
  // The last 30 UTC dates, the dates the README badge counts, applied to the day each attempt started. It is
  // drawn only once the oldest page was reached: before that the page holds some of those dates and cannot
  // say which. Even then it adds up only the attempts loaded. Only an attempt with a command that has both
  // timings adds to the figure, and the line says how many did and how many were left out, under which filters.
  // A window where none did is not measured: it never reads 0. A measured zero (every paired command ran) does.
  function renderWindow(rows) {
    const box = byId("window");
    box.hidden = Boolean(single) || store.size === 0 || next !== null;
    if (box.hidden) {
      box.replaceChildren();
      return;
    }
    const today = dayOf(Math.floor(Date.now() / 1000));
    const startDay = today - (WINDOW_DAYS - 1);
    const inside = rows.filter((r) => {
      const d = dayOf(r.run.started_at);
      return d >= startDay && d <= today;
    });
    const paired = inside.filter((r) => measuredOf(r) !== null);
    const left = inside.length - paired.length;
    let what;
    if (!inside.length) what = filtering() ? "no run attempt matches the filters." : "no run attempts started.";
    else if (!paired.length) what = `not measured, as no command in the ${plural(inside.length, "run attempt")} has both timings.`;
    else {
      const saved = sum(paired).realized;
      const basis = left ? `${count(paired.length)} of ${plural(inside.length, "run attempt")}` : plural(paired.length, "run attempt");
      const out = left ? `; ${left === 1 ? "1 has" : `${count(left)} have`} no command with both timings and ${left === 1 ? "is" : "are"} left out` : "";
      what = [el("span", { id: "window-saved", class: "num", title: exact(saved), data: { ms: saved }, text: dur(saved) }), ` saved, gross, from ${basis}${out}.`];
    }
    // With a badge reading loaded, the line under this one shows its figure and says how it differs.
    box.replaceChildren(...[
      el("p", null, el("b", { text: `Last ${WINDOW_DAYS} UTC days` }), `, ${span(startDay * DAY, today * DAY)}: `, what, " ", filterStatement()),
      newestReading() === null
        ? el("p", { id: "badge-note", text: "The README badge is a different measurement: saved time after Stoop's own overhead is taken off, from Stoop Metrics, over CI jobs only." })
        : null,
    ].filter(Boolean));
  }
  function renderBand(t, rows) {
    const all = store.size;
    const shown = single ? rows.length > 0 : all > 0;
    byId("tiles").hidden = !shown;
    byId("compare").hidden = !shown;
    byId("figure").hidden = !shown;
    const box = byId("compare");
    box.dataset.state = t.measured ? "paired" : "none";
    byId("compare-bars").replaceChildren(...(t.measured ? [pairBars(t.without, t.with, { ids: { full: "cmp-full", stooped: "cmp-stooped" } })] : []));
    const saved = byId("saved");
    saved.textContent = t.measured ? dur(t.realized) : "Not measured";
    saved.classList.toggle("word", !t.measured);
    saved.title = t.measured ? `${exact(t.realized)}: Full minus Stooped` : "";
    saved.dataset.ms = t.measured ? String(t.realized) : "";
    byId("saved-note").textContent = t.measured ? (single ? "Saved" : "Saved, gross") : notMeasuredNote(t);
    byId("cmp-pct").textContent = t.measured ? ofFull(t.realized, t.without) : "";
    byId("cmp-cover").textContent = coverText(t);
    byId("cmp-meter").hidden = !t.measured;
    byId("cmp-meter").style.setProperty("--w", `${t.matched + t.unmatched > 0 ? (t.matched / (t.matched + t.unmatched)) * 100 : 0}%`);
    const cost = byId("cost");
    cost.textContent = costWord(t);
    cost.classList.toggle("word", !t.priced && (t.realized > 0 || t.unknown > 0 || !t.measured));
    cost.title = t.priced ? `${microsText(t.usd)} for ${exact(t.priced)} of priced time` : t.unpriced ? `${exact(t.unpriced)} not priced` : "";
    cost.dataset.micros = String(t.usd);
    byId("cost-note").textContent = costNote(t);
    byId("cost-meter").style.setProperty("--w", `${t.realized > 0 ? (t.priced / t.realized) * 100 : 0}%`);
    byId("cost-meter").title = t.realized > 0 ? `Priced: ${share(t.priced, t.realized) ?? "0%"} of Saved` : "";
    const items = attentionItems(t);
    const flagged = single ? (t.gappy || t.dark ? 1 : 0) : t.attention;
    byId("attention").textContent = single ? (flagged ? "Check" : "Clear") : count(flagged);
    byId("attention").classList.toggle("word", Boolean(single));
    byId("attention").classList.toggle("calm", flagged === 0);
    // Only the causes present are named: runs with evidence gaps and every minute priced are never said
    // to lack a price.
    const causes = t.gappy && t.dark ? `${count(t.gappy)} with evidence gaps, ${count(t.dark)} with no price` : t.gappy ? "evidence gaps" : "Saved with no price";
    byId("attention-note").textContent = single
      ? (flagged ? (t.gappy && t.dark ? "evidence gaps, and no runner priced" : t.gappy ? "evidence gaps" : "no runner priced") : t.unpricedRuns ? "timed and matched; some of Saved not priced" : "timed, matched and priced throughout")
      : flagged ? `of ${plural(t.runs, "run")}: ${causes}` : t.unpricedRuns ? "no gaps; some of Saved not priced" : "every run in view timed, matched and priced";
    byId("attention-list").replaceChildren(...items.map((item) => el("li", null, item)));
    renderSpark(rows, t);
    let parts;
    if (single) parts = [rows.length ? `Started ${stamp(rows[0].run.started_at, true)} UTC, last updated ${stamp(rows[0].run.updated_at, true)} UTC.` : "This run attempt is not in the data."];
    else if (all === 0) parts = ["No run attempts have been published for this repository in the last 90 days."];
    else {
      // Saved is gross: Stoop's own time is left on, not taken off.
      parts = rowsCovered(rows, t);
      if (t.measured) parts.push([el("b", { text: "Gross:" }), " Stoop's own checking, restoring and replay time is not taken off."]);
    }
    // A command without both timings may have run, been skipped, or sat in a job the planner left out.
    // Only its own time is unknown, so only it is left out.
    if (rows.length && t.unknown) {
      // With nothing measured there is no rest of a run to count.
      const rest = t.measured ? `; the rest of ${t.unknown === 1 ? "its run" : "each run"} still counts` : "";
      parts.push(t.unknown === 1
        ? `1 command without both timings is left out of the totals${rest}.`
        : `${count(t.unknown)} commands without both timings are left out of the totals${rest}.`);
    }
    const scope = byId("scope");
    scope.replaceChildren();
    kids(scope, spaced(parts));
  }

  // ---------- the README badge, as a CI report read it ----------
  // A version 2 record may carry the README badge as the CI job that published it read it from Stoop Metrics: the
  // whole repository's CI jobs over the 30 UTC days that end on the day it was read, net of Stoop's own overhead.
  // Readings overlap one another, so they are never added together, and the filters never apply to one: the band
  // shows the newest reading any loaded attempt carries, in the badge's own steps. With no reading loaded it shows
  // nothing at all, never a zero, and nothing else on the page calls a figure net.
  function newestReading() {
    let best = null;
    let from = null;
    for (const r of store.values()) {
      const b = r.badge_snapshot;
      if (b === undefined) continue;
      // Two attempts that carry a reading of the same second: the later attempt's, whatever order the pages came in.
      if (best === null || b.as_of > best.as_of || (b.as_of === best.as_of && chrono(r, from) > 0)) {
        best = b;
        from = r;
      }
    }
    return best;
  }
  // The badge's steps (collector/badge/render.go), so the page and the badge say the same: no net saving at or
  // below zero, under a minute below 60 s, and above that whole minutes, rounded down. Whole-number steps keep the
  // rounding exact across the safe range.
  function readingFigure(ms) {
    if (ms <= 0) return "no net saving";
    if (ms < 60000) return "under 1 minute saved, net";
    const minutes = (ms - (ms % 60000)) / 60000;
    const m = minutes % 60;
    const h = (minutes - m) / 60;
    return `${[h ? `${count(h)} h` : null, m ? `${m} m` : null].filter(Boolean).join(" ")} saved, net`;
  }
  // An attempt not loaded may carry a newer reading, so until the oldest page is in the line says so, and why.
  function readingCaveat() {
    if (next === null && !stale) return null;
    if (stale) return "The report could not continue to older run attempts, and they may hold a newer one.";
    if (loadError === "signin") return "Your session ended before older run attempts loaded, and they may hold a newer one.";
    if (loadError !== null) return "Older run attempts did not load, and they may hold a newer one.";
    if (capped) return `Loading stopped by itself after ${AUTO_PAGES} older pages, and the attempts not loaded may hold a newer one.`;
    return "Older run attempts are not loaded yet, and they may hold a newer one.";
  }
  function renderReading() {
    const box = byId("reading");
    if (!box) return;
    const b = single ? null : newestReading();
    box.hidden = b === null;
    if (b === null) {
      box.replaceChildren();
      return;
    }
    const ms = b.net_saved_ms;
    const day = dayOf(b.as_of);
    const caveat = readingCaveat();
    box.replaceChildren(
      el("p", null, el("b", { text: "README badge" }), `, read by a CI report on ${stamp(b.as_of, true)} UTC: `,
        el("span", { id: "reading-saved", class: "num", title: exact(ms), data: { ms }, text: readingFigure(ms) }),
        `, across ${plural(b.jobs, "CI job")} ${span((day - (WINDOW_DAYS - 1)) * DAY, day * DAY)}.`),
      el("p", null, el("b", { text: "Net:" }), ` Stoop's own overhead is taken off, and the badge covers the whole repository, so the filters do not apply. This is the newest reading in the loaded run attempts.${caveat ? ` ${caveat}` : ""}`));
  }

  // ---------- the strip: the sections, and the filters when there are any ----------
  const seen = new Map();
  let shownSections = "";
  function mark() {
    const links = [...byId("section-links").querySelectorAll("a")];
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
    const list = (single ? SINGLE_SECTIONS : HISTORY_SECTIONS).filter(([id]) => {
      const section = byId(id);
      return section !== null && section.closest("[hidden]") === null;
    });
    byId("back").hidden = !single || !base;
    byId("sections").hidden = !single && list.length < 2;
    const key = list.map(([id]) => id).join(" ");
    if (key !== shownSections) {
      shownSections = key;
      byId("section-links").replaceChildren(...list.map(([id, label]) => el("li", null, el("a", { data: { section: id }, text: label }))));
      for (const [id] of list) spy.observe(byId(id));
    }
    // Moving between sections keeps the filters in the address, so it can still be shared.
    for (const a of byId("section-links").querySelectorAll("a")) a.setAttribute("href", single ? `#${a.dataset.section}` : hashFor(a.dataset.section, filter));
    mark();
  }
  function renderFiltered(rows) {
    const box = byId("filtered");
    box.hidden = Boolean(single) || store.size === 0 || !filtering();
    if (box.hidden) {
      box.replaceChildren();
      return;
    }
    const what = filterWords();
    box.replaceChildren(
      el("p", null, el("b", { text: "Filtered" }), `: ${what.join(", ")}. ${count(rows.length)} of ${plural(store.size, "loaded run attempt")}.`),
      el("button", { type: "button", class: "quiet", on: { click: clearFilters } }, "Clear filters"));
  }

  // ---------- filters ----------
  function renderFilterOptions() {
    const rows = [...store.values()];
    const source = byId("f-source");
    source.replaceChildren(...SOURCES.map(([value, label]) => {
      const n = value === "all" ? rows.length : rows.filter((r) => r.run.ref_kind === value).length;
      return el("option", { value, text: `${label} (${count(n)})` });
    }));
    source.value = filter.source;
    const names = workflowNames();
    const ids = [...new Set(rows.map((r) => r.run.workflow_id))];
    const labelOf = (id) => names.get(id) ?? `Workflow ${id} (name not available)`;
    ids.sort((a, b) => labelOf(a).localeCompare(labelOf(b), "en") || a - b);
    const workflow = byId("f-workflow");
    workflow.replaceChildren(el("option", { value: "all", text: "All workflows" }), ...ids.map((id) => el("option", { value: String(id), text: clip(labelOf(id)) })));
    workflow.value = ids.some((id) => String(id) === filter.workflow) ? filter.workflow : "all";
    filter.workflow = workflow.value;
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
    const split = t.realized > 0 ? (t.planner / t.realized) * 100 : 0;
    const gaps = t.unknown + t.unverified + t.conflicts;
    const others = [
      [t.partial, "partly read"], [t.unavailable, "with no readable record"], [t.untracked, "not run by Stoop"],
      [t.not_run, "that did not run"], [t.pending, "still running when reported"],
    ].filter(([n]) => n > 0).map(([n, what]) => `${count(n)} ${what}`);
    const cmdParts = [`${count(t.skipped)} skipped`, `${count(t.ran)} ran${t.failed ? ` (${count(t.failed)} failed)` : ""}`];
    if (t.exited_early) cmdParts.push(`${count(t.exited_early)} exited early`);
    const pricedShare = t.realized > 0 ? (t.priced / t.realized) * 100 : 0;
    tally.replaceChildren(...[
      t.measured ? line("Full", dur(t.without), "command work in full", { class: "cmp", title: exact(t.without), data: { metric: "full-ms" } }) : null,
      t.measured ? line("Stooped", dur(t.with), "command work that ran", { class: "cmp", title: exact(t.with), data: { metric: "stooped-ms" } }) : null,
      t.measured
        ? line("Saved", dur(t.realized), t.realized === 0 && t.unknown ? "no measured saving" : ofFull(t.realized, t.without), { class: "total", title: exact(t.realized), vars: { "--split": `${split}%` }, data: { metric: "saved-ms" } })
        : line("Saved", "Not measured", "no Full and Stooped timings in view", { class: "total", data: { metric: "saved-ms" } }),
      t.measured ? line("Jobs not launched", dur(t.planner), "part of Saved", { title: exact(t.planner) }) : null,
      t.measured ? line("Commands skipped", dur(t.post), "part of Saved", { title: exact(t.post) }) : null,
      t.left ? line("Older runs", count(t.left), "no Full and Stooped timings; left out", { class: "flag", data: { metric: "left-runs" } }) : null,
      line("Estimated cost saved", costWord(t), costNote(t),
        { class: "cost", title: microsText(t.usd), vars: { "--priced": `${pricedShare}%` }, data: { metric: "cost-usd-micros", micros: t.usd } }),
      t.measured ? line("Saved, not priced", dur(t.unpriced), t.unpriced ? "no published rate for these runners" : "every saved minute has a rate",
        { class: t.unpriced ? "flag" : null, title: exact(t.unpriced), data: { metric: "unpriced-ms" } }) : null,
      shadow ? line("Historical shadow estimate", dur(t.projected), `older records only, not added${t.ppriced ? `; ${money(t.pusd)} for ${dur(t.ppriced)} priced, ${dur(t.punpriced)} not` : "; not priced"}`,
        { class: "muted", title: exact(t.projected), data: { metric: "shadow-priced-ms", priced: t.ppriced } }) : null,
      line("Evidence gaps", count(gaps), gaps ? `${plural(t.unknown, "untimed command")}, ${count(t.unverified)} unverified and ${count(t.conflicts)} conflicting receipts; only that work is left out` : "every command and receipt read was timed and matched",
        { class: gaps ? "flag" : null }),
      line("Jobs read in full", `${count(t.tracked)} of ${count(t.jobs)}`, others.length ? `also ${others.slice(0, 2).join(", ")}` : `recorded job time ${dur(t.runner_ms)}`),
      line("Commands", count(t.commands), `${cmdParts.join(", ")}; lookups ${dur(t.lookup_ms)}`),
    ].filter(Boolean));
  }

  function loadControls() {
    if (single) return [];
    const parts = [];
    const button = (label, action) => el("button", { type: "button", class: "quiet strong", disabled: loading || null, on: { click: action } }, label);
    const problem = loadError && loadError !== "signin" ? el("span", { role: "status", text: loadError }) : null;
    parts.push(`${plural(store.size, "run attempt")} loaded, newest first.`);
    if (stale) {
      parts.push("The report can no longer continue from where this page left off, so that page of older runs was not added and the totals above are as they were. Reloading replaces what is held with the newest runs, from which older pages load again.");
      parts.push(problem);
      if (base) parts.push(button(loading ? "Loading the newest runs…" : "Reload from the newest runs", reloadAndLoad));
    } else if (next === null) {
      parts.push("All pages are loaded, back to the oldest (reports keep 90 days). Attempts published since this page opened may not be included.");
      parts.push(problem);
    } else {
      parts.push("Older attempts are not loaded yet, and no total includes them.");
      if (capped) parts.push(`Loading on its own stopped after ${AUTO_PAGES} older pages.`);
      parts.push(problem);
      if (base) parts.push(button(loading ? "Loading older runs…" : problem ? "Try again" : "Load older runs", autoLoad));
    }
    if (loadError === "signin") {
      parts.push(el("span", { role: "status" }, "Your session ended. ", el("a", { href: `/auth/login?return=${encodeURIComponent(location.pathname)}`, text: "Sign in again" })));
    }
    if (base) parts.push(el("a", { href: `${base}/data.json`, download: `${slug}-history.json`, text: "Newest page as JSON" }));
    return parts.filter(Boolean);
  }
  function renderCoverage() {
    keepFocus(() => {
      byId("coverage").replaceChildren(...spaced(loadControls()));
      byId("more").replaceChildren(...spaced(loadControls()));
    });
    // The badge reading says whether older attempts are loaded, so it follows the same loading state.
    renderReading();
  }

  // One page of history from the service. Returns the page, or "refused" for a 400, or null with
  // loadError saying what went wrong; what: the runs being asked for, as the messages name them.
  async function fetchPage(url, what) {
    try {
      const response = await fetch(url, { credentials: "same-origin", cache: "no-store", redirect: "error", headers: { accept: "application/json" } });
      if (response.status === 401) {
        loadError = "signin";
        return null;
      }
      if (response.status === 400) return "refused";
      if (!response.ok) {
        loadError = `The ${what} could not be loaded: the server answered ${response.status}.`;
        return null;
      }
      const page = await response.json().catch(() => null);
      if (validHistory(page, repo, mode)) return page;
      loadError = `The ${what} did not match the expected format, so they were not added.`;
    } catch {
      loadError = `The ${what} could not be loaded. Check the connection and try again.`;
    }
    return null;
  }

  // Older pages are added to what is held. A refused cursor adds nothing and leaves every total as it
  // was; a failure that may pass keeps the cursor for another try.
  async function loadOlder() {
    if (!base || next === null || stale || loading) return;
    loading = true;
    loadError = null;
    renderCoverage();
    const page = await fetchPage(`${base}/data.json?before=${encodeURIComponent(next)}`, "older runs");
    loading = false;
    // Signing out emptied the page while this was in flight, so there is nothing left to draw on.
    if (gone) return;
    if (page === "refused") stale = true;
    else if (page) {
      add(page.rows);
      next = page.next;
      renderFilterOptions();
    }
    renderAll();
  }

  // Older pages load on their own, one request at a time, through loadOlder. The last page, a refused
  // cursor, a lost sign-in, any failure or AUTO_PAGES pages ends it, and nothing retries by itself: a stop
  // leaves the button where it was, and the reader asks again with it, which starts this over.
  async function autoLoad() {
    capped = false;
    for (let n = 0; n < AUTO_PAGES; n += 1) {
      if (gone || next === null || stale || loading) return;
      await loadOlder();
      if (loadError !== null) return;
    }
    if (!gone && next !== null && !stale) {
      capped = true;
      renderCoverage();
    }
  }

  // The reader asked for the newest runs again, so older ones follow on their own, as they did the first time.
  async function reloadAndLoad() {
    await reloadNewest();
    await autoLoad();
  }

  // Starting again replaces everything held with the newest page, so no total mixes what was read
  // before the cursor went stale with what is read now.
  async function reloadNewest() {
    if (!base || loading) return;
    loading = true;
    loadError = null;
    renderCoverage();
    const page = await fetchPage(`${base}/data.json`, "newest runs");
    loading = false;
    if (gone) return;
    if (page === "refused") loadError = "The newest runs could not be loaded: the server answered 400.";
    else if (page) {
      store.clear();
      add(page.rows);
      next = page.next;
      stale = false;
      if (open !== null && !store.has(open)) open = null;
      renderFilterOptions();
    }
    renderAll();
  }

  // ---------- where the time was saved ----------
  function tallyOf(rows) {
    const g = { runs: 0, realized: 0, planner: 0, projected: 0, unknown: 0, last: 0, queue: 0, usd: 0, priced: 0, measured: 0 };
    for (const r of rows) {
      g.runs += 1;
      g.realized += savedOf(r);
      g.usd += usdOf(r);
      g.priced += pricedOf(r);
      if (measuredOf(r)) {
        g.measured += 1;
        g.planner += r.savings.planner_ms;
      }
      g.projected += r.savings.projected_ms;
      g.unknown += r.savings.unknown;
      g.last = Math.max(g.last, r.run.started_at);
      if (r.run.ref_kind === "merge_queue") g.queue += 1;
    }
    return g;
  }
  function groupBy(rows, keyFn) {
    const groups = new Map();
    for (const r of rows) {
      const k = keyFn(r);
      if (k === undefined) continue;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(r);
    }
    // A line with nothing measured sorts below every measured one, a measured zero included.
    const saved = (g) => (g.measured ? g.realized : -1);
    return [...groups.entries()].map(([key, list]) => ({ key, ...tallyOf(list) }))
      .sort((a, b) => saved(b) - saved(a) || b.runs - a.runs || b.last - a.last);
  }
  // One breakdown: each line a way into the runs behind it, its share of Saved in view, and
  // any shadow estimate beside it, never added. A line whose runs measured nothing says so, never 0 s.
  function splitTable(caption, head, groups, total, label) {
    const shown = groups.slice(0, TOP);
    const max = shown.reduce((m, g) => Math.max(m, g.realized), 0);
    const table = el("table", { class: "split-table" },
      el("caption", { text: caption }),
      el("thead", null, el("tr", null,
        el("th", { scope: "col", text: head }),
        el("th", { scope: "col", class: "n", text: "Attempts" }),
        el("th", { scope: "col", class: "n", text: "Est. cost" }),
        el("th", { scope: "col", class: "n", text: "Saved" }))),
      el("tbody", null, shown.map((g) => {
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
            el("td", { class: "n c-cost", colspan: 2 }, el("span", { class: "na", title: "No Full and Stooped timings: left out of the totals", text: "Not measured" }), notes));
        }
        const part = share(g.realized, total);
        return el("tr", null,
          el("th", { scope: "row" }, label(g)),
          el("td", { class: "n num", text: count(g.runs) }),
          el("td", { class: "n c-cost" }, costFigure({ usd: g.usd, priced: g.priced, realized: g.realized, unknown: g.unknown, measured: g.measured })),
          el("td", { class: "n" },
            el("span", { class: "num", title: exact(g.realized), text: dur(g.realized) }),
            part ? el("span", { class: "share", text: ` ${part}` }) : null,
            el("span", { class: `mini${g.realized ? "" : " zero"}`, "aria-hidden": "true", vars: { "--w": `${max > 0 ? (g.realized / max) * 100 : 0}%`, "--split": `${g.realized > 0 ? (g.planner / g.realized) * 100 : 0}%` } }),
            notes));
      })));
    // The lines left out sort below those shown: measured ones saved less, and the rest measured nothing.
    const rest = groups.slice(TOP);
    const none = rest.filter((g) => !g.measured).length;
    const more = none === rest.length ? "none of them measured" : none ? "with less saved or none measured" : "with less saved";
    return [table, rest.length ? el("p", { class: "more-note", text: `${count(rest.length)} more in view, ${more}.` }) : null];
  }
  function renderWhere(rows, t) {
    const section = byId("where");
    section.hidden = Boolean(single) || store.size === 0;
    if (section.hidden) return;
    const names = workflowNames();
    byId("where-note").textContent = rows.length
      ? `${t.measured ? "" : `Not measured: ${notMeasuredNote(t)}, so no line has a Saved. `}Select a name to show only its runs.${shadow ? " Shadow estimates are never added." : ""}`
      : "No loaded run attempt matches the filters, so there is nothing to split.";
    const fill = (id, parts) => byId(id).replaceChildren(...[parts].flat().filter(Boolean));
    if (!rows.length) {
      for (const id of ["by-source", "by-workflow", "by-pr", "by-branch"]) fill(id, []);
      return;
    }
    const sourceText = Object.fromEntries(SOURCES);
    fill("by-source", splitTable("By source", "Source", groupBy(rows, (r) => r.run.ref_kind), t.realized,
      (g) => drill({ source: g.key }, sourceText[g.key])));
    fill("by-workflow", splitTable("By workflow", "Workflow", groupBy(rows, (r) => r.run.workflow_id), t.realized,
      (g) => {
        const name = names.get(g.key) ?? null;
        return drill({ workflow: String(g.key) }, name !== null ? clip(name) : na(`Workflow ${g.key}, name not available`));
      }));
    const prs = groupBy(rows.filter((r) => r.run.pr_number !== null), (r) => r.run.pr_number);
    fill("by-pr", prs.length ? splitTable("Pull requests, with their merge queue runs", "Pull request", prs, t.realized, (g) => [
      drill({ query: `#${g.key}` }, `#${g.key}`), " ", external(gh(`pull/${g.key}`), el("span", { class: "vh", text: `Pull request #${g.key} on GitHub` })),
      el("span", { class: "sub", text: g.queue ? `${plural(g.runs - g.queue, "pull request run")}, ${plural(g.queue, "merge queue run")}` : plural(g.runs, "pull request run") }),
    ]) : []);
    const pushes = groupBy(rows.filter((r) => r.run.ref_kind === "branch"), (r) => r.branch ?? "");
    fill("by-branch", pushes.length ? splitTable("Branches, from pushes", "Branch", pushes, t.realized,
      (g) => (g.key === "" ? na("Branch name not available") : drill({ source: "branch", query: g.key }, el("span", { class: "mono", text: clip(g.key) })))) : []);
  }

  // ---------- charts ----------
  const STEPS = [1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5, 108e5, 216e5, 432e5, 864e5];
  function scale(max) {
    let step = STEPS.find((s) => max / s <= 4);
    if (step === undefined) {
      step = 864e5;
      while (max / step > 4) step *= 2;
    }
    return { step, top: Math.max(step, Math.ceil(max / step) * step) };
  }
  function axisText(ms) {
    if (ms === 0) return "0";
    if (ms < 6e4) return `${ms / 1e3} s`;
    if (ms < 36e5) return `${ms / 6e4} m`;
    return `${count(ms / 36e5)} h`;
  }
  function frame(host) {
    const width = Math.max(240, Math.floor(host.clientWidth));
    return { width, height: width < 520 ? 210 : 250, left: 46, right: 12, top: 12, bottom: 28 };
  }
  function grid(g, f, top) {
    const { step } = scale(top);
    const y = (v) => f.top + (1 - v / top) * (f.height - f.top - f.bottom);
    const nodes = [];
    for (let v = 0; v <= top + 1; v += step) {
      nodes.push(sv("line", { class: v === 0 ? "base" : "axis", x1: f.left, x2: f.width - f.right, y1: y(v), y2: y(v) }));
      nodes.push(sv("text", { class: "tick", x: f.left - 8, y: y(v) + 4, "text-anchor": "end", text: axisText(v) }));
    }
    kids(g, nodes);
    return y;
  }

  function renderDays(rows, t) {
    const host = byId("plot-days");
    const readout = byId("readout-days");
    const table = byId("table-days");
    const f = frame(host);
    if (!rows.length) {
      host.replaceChildren(el("p", { class: "empty-plot", text: "No run attempts in view." }));
      readout.textContent = "";
      table.replaceChildren();
      return;
    }
    // Each day counts its measured runs too: a day, or the days to date, with none measured is not measured,
    // never 0 s.
    const byDay = new Map();
    for (const r of rows) {
      const d = dayOf(r.run.started_at);
      const e = byDay.get(d) ?? { runs: 0, measured: 0, planner: 0, post: 0, projected: 0 };
      e.runs += 1;
      if (measuredOf(r)) {
        e.measured += 1;
        e.planner += r.savings.planner_ms;
        e.post += r.savings.post_launch_ms;
      }
      e.projected += r.savings.projected_ms;
      byDay.set(d, e);
    }
    const lo = dayOf(t.first);
    const hi = dayOf(t.last);
    const points = [{ d: lo, planner: 0, post: 0, shadow: 0, measured: 0, day: null }];
    let cp = 0;
    let cq = 0;
    let cs = 0;
    let cm = 0;
    for (let d = lo; d <= hi; d += 1) {
      const e = byDay.get(d) ?? null;
      if (e) {
        cp += e.planner;
        cq += e.post;
        cs += e.projected;
        cm += e.measured;
      }
      points.push({ d: d + 1, planner: cp, post: cq, shadow: cs, measured: cm, day: e, at: d });
    }
    const unmeasured = () => el("span", { class: "na", text: "Not measured" });
    table.replaceChildren(
      el("thead", null, el("tr", null, ["Day (UTC)", "Run attempts", "Saved that day", "Saved to date", shadow ? "Historical shadow that day" : null].filter(Boolean).map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", null, points.filter((p) => p.day).map((p) => el("tr", null,
        el("td", { text: dayText(p.at, true) }),
        el("td", { class: "num", text: count(p.day.runs) }),
        el("td", { class: "num" }, p.day.measured ? dur(p.day.planner + p.day.post) : unmeasured()),
        el("td", { class: "num" }, p.measured ? dur(p.planner + p.post) : unmeasured()),
        shadow ? el("td", { class: "num", text: dur(p.day.projected) }) : null))));
    // With no run in view measured there is no Saved to draw. A historical shadow estimate is a series of its own, kept
    // apart from Saved, so older records that hold one still draw it; with neither, the chart says why it is empty.
    if (!t.measured && !shadow) {
      host.replaceChildren(el("p", { class: "empty-plot", text: `Not measured: ${notMeasuredNote(t)}.` }));
      readout.textContent = "";
      return;
    }
    const top = scale(Math.max(cp + cq, cs, 1)).top;
    const g = sv("g");
    const y = grid(g, f, top);
    const x = (d) => f.left + ((d - lo) / (hi + 1 - lo)) * (f.width - f.left - f.right);
    // Saved begins where measuring did, at the start of the first day with a measured run. The days before it have no
    // Saved to draw, which is not a Saved of zero; a measured zero after it is drawn as zero.
    const first = points.findIndex((p) => p.measured > 0);
    const saved = first === -1 ? [] : points.slice(first - 1);
    const area = (lower, upper, cls) => {
      const up = saved.map((p) => `${x(p.d).toFixed(1)},${y(upper(p)).toFixed(1)}`);
      const down = saved.slice().reverse().map((p) => `${x(p.d).toFixed(1)},${y(lower(p)).toFixed(1)}`);
      return sv("polygon", { class: cls, points: [...up, ...down].join(" ") });
    };
    kids(g, [
      saved.length ? area(() => 0, (p) => p.planner, "a-planner") : null,
      saved.length ? area((p) => p.planner, (p) => p.planner + p.post, "a-post") : null,
      shadow ? sv("polyline", { class: "l-shadow", points: points.map((p) => `${x(p.d).toFixed(1)},${y(p.shadow).toFixed(1)}`).join(" ") }) : null,
    ]);
    const labels = [[lo, "start"], [hi + 1, "end"]];
    if (hi - lo >= 6) labels.splice(1, 0, [Math.round((lo + hi + 1) / 2), "middle"]);
    for (const [d, anchor] of labels) {
      const shown = anchor === "end" ? d - 1 : d;
      kids(g, sv("text", { class: "tick", x: x(d), y: f.height - 8, "text-anchor": anchor, text: dayText(shown, false) }));
    }
    const guide = sv("line", { class: "guide", y1: f.top, y2: f.height - f.bottom, visibility: "hidden" });
    const dot = sv("circle", { class: "dot", r: 3.5, visibility: "hidden" });
    const end = points[points.length - 1];
    const when = span(t.first, t.last);
    const total = t.measured
      ? `${dur(end.planner + end.post)} saved, ${dur(end.planner)} in jobs not launched and ${dur(end.post)} in skipped commands.`
      : `Saved is not measured, as ${notMeasuredNote(t)}.`;
    const resting = `${when[0].toUpperCase()}${when.slice(1)}: ${total}${shadow ? ` Historical shadow estimate ${dur(end.shadow)}, not added.` : ""}`;
    readout.textContent = resting;
    const hit = sv("rect", { class: "hit", x: f.left, y: f.top, width: f.width - f.left - f.right, height: f.height - f.top - f.bottom });
    const show = (event) => {
      const box = svg.getBoundingClientRect();
      const px = ((event.clientX - box.left) / box.width) * f.width;
      const d = Math.min(hi, Math.max(lo, Math.floor(lo + ((px - f.left) / (f.width - f.left - f.right)) * (hi + 1 - lo))));
      const p = points.find((q) => q.at === d);
      guide.setAttribute("x1", x(d + 1));
      guide.setAttribute("x2", x(d + 1));
      guide.setAttribute("visibility", "visible");
      // The dot marks Saved to date, so a day has one only once a run has been measured: a measured zero sits on the
      // base line, and a day before anything was measured has no point to mark.
      dot.setAttribute("cx", x(d + 1));
      dot.setAttribute("cy", y(p.planner + p.post));
      dot.setAttribute("visibility", p.measured ? "visible" : "hidden");
      const that = !p.day ? "No run attempts that day." : `That day: ${plural(p.day.runs, "run attempt")}, ${p.day.measured ? `${dur(p.day.planner + p.day.post)} saved` : "none measured"}.`;
      const toDate = p.measured ? `${dur(p.planner + p.post)} saved (${dur(p.planner)} not launched, ${dur(p.post)} skipped)` : "nothing measured yet";
      readout.textContent = `By the end of ${dayText(d, true)}: ${toDate}${shadow ? `; historical shadow estimate ${dur(p.shadow)}` : ""}. ${that}`;
    };
    hit.addEventListener("pointermove", show);
    hit.addEventListener("pointerdown", show);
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

  function runSummary(r) {
    const u = r.run;
    const s = r.savings;
    const ref = u.pr_number !== null ? ` · PR #${u.pr_number}` : r.branch !== null ? ` · ${clip(r.branch)}` : "";
    const untimed = s.unknown ? `; ${plural(s.unknown, "command")} without both timings, left out` : "";
    const c = cmpOf(r);
    if (!c) return `${stamp(u.started_at, true)} UTC · run ${u.id}, attempt ${u.attempt}${ref}: an older record with no Full and Stooped timings, left out of the totals.`;
    if (!c.matched) return `${stamp(u.started_at, true)} UTC · run ${u.id}, attempt ${u.attempt}${ref}: not measured, as no command has both timings; left out of the totals.`;
    const priced = pricedOf(r) > 0 ? `, est. ${money(usdOf(r))}` : s.realized_ms ? ", not priced" : "";
    return `${stamp(u.started_at, true)} UTC · run ${u.id}, attempt ${u.attempt}${ref}: Full ${dur(c.without_ms)}, Stooped ${dur(c.with_ms)}, Saved ${dur(s.realized_ms)}${priced} (${dur(s.planner_ms)} not launched, ${dur(s.post_launch_ms)} skipped)${s.projected_ms ? `; historical shadow ${dur(s.projected_ms)}` : ""}${untimed}.`;
  }

  function renderRuns(rows) {
    const host = byId("plot-runs");
    const readout = byId("readout-runs");
    if (!rows.length) {
      host.replaceChildren(el("p", { class: "empty-plot", text: "No run attempts in view." }));
      readout.textContent = "";
      return;
    }
    const list = rows.slice().sort(chrono);
    const shown = list.slice(-RUN_CHART_LIMIT);
    const f = frame(host);
    const top = scale(Math.max(1, ...shown.map((r) => Math.max(savedOf(r), r.savings.projected_ms)))).top;
    const g = sv("g");
    const y = grid(g, f, top);
    const plotW = f.width - f.left - f.right;
    const slot = plotW / shown.length;
    const bar = Math.max(1, slot > 8 ? slot * 0.68 : slot > 3 ? slot - 1 : slot);
    const baseY = y(0);
    // A hollow mark at the base is a run with nothing measured, and the readout says so whenever one is drawn.
    const hollow = shown.filter((r) => !measuredOf(r)).length;
    const none = hollow === shown.length;
    const marks = none ? " None is measured, so each is a hollow mark at the base." : hollow ? " A hollow mark at the base is a run not measured." : "";
    const lead = list.length > shown.length ? `The latest ${count(shown.length)} of ${plural(list.length, "run attempt")} in view` : `${plural(list.length, "run attempt")} in view`;
    const resting = `${lead}, oldest on the left.${marks} Select ${none ? "a mark" : "a bar"} to open it in the run list.`;
    readout.textContent = resting;
    shown.forEach((r, i) => {
      const s = r.savings;
      const k = keyOf(r);
      const x0 = f.left + i * slot;
      const bx = x0 + (slot - bar) / 2;
      const old = !measuredOf(r);
      const hp = old ? 0 : baseY - y(s.planner_ms);
      const hq = old ? 0 : baseY - y(s.post_launch_ms);
      const parts = [sv("rect", { class: "hit", x: x0, y: f.top, width: slot, height: f.height - f.top - f.bottom })];
      if (hp > 0) parts.push(sv("rect", { class: "a-planner", x: bx, y: baseY - hp, width: bar, height: hp }));
      if (hq > 0) parts.push(sv("rect", { class: "a-post", x: bx, y: baseY - hp - hq, width: bar, height: hq }));
      if (s.projected_ms > 0) parts.push(sv("rect", { class: "b-shadow", x: bx, y: y(s.projected_ms), width: bar, height: baseY - y(s.projected_ms) }));
      // A run with no Full and Stooped timings, an older record or one with no command that has both
      // timings, draws as a hollow mark at the base: a measured zero draws nothing.
      if (old) parts.push(sv("rect", { class: "m-old", x: bx, y: baseY - 3, width: bar, height: 3 }));
      if (hasGap(r)) parts.push(sv("circle", { class: "m-gap", cx: x0 + slot / 2, cy: baseY + 6, r: Math.max(1.2, Math.min(3, slot / 3)) }));
      const slotG = sv("g", { class: `slot${k === open ? " sel" : ""}`, data: { key: k } }, parts);
      slotG.addEventListener("pointerenter", () => { readout.textContent = runSummary(r); });
      slotG.addEventListener("pointerleave", () => { readout.textContent = resting; });
      slotG.addEventListener("click", () => choose(k, { scroll: true }));
      kids(g, slotG);
    });
    const lo = shown[0].run.started_at;
    const hi = shown[shown.length - 1].run.started_at;
    kids(g, [
      sv("text", { class: "tick", x: f.left, y: f.height - 6, "text-anchor": "start", text: dayText(dayOf(lo), false) }),
      sv("text", { class: "tick", x: f.width - f.right, y: f.height - 6, "text-anchor": "end", text: dayText(dayOf(hi), false) }),
    ]);
    host.replaceChildren(sv("svg", {
      viewBox: `0 0 ${f.width} ${f.height}`, width: f.width, height: f.height, role: "img",
      "aria-label": `Saved per run attempt, ${resting} Every bar is also a row in the run list.`,
    }, g));
  }

  function renderCharts(rows, t) {
    const section = byId("trend");
    section.hidden = Boolean(single) || store.size === 0;
    if (section.hidden) return;
    renderDays(rows, t);
    renderRuns(rows);
  }

  // ---------- energy and carbon, from measured Saved and two averages ----------
  // A result line: the figure, then either the formula that made it or why there is none.
  function sumLine(label, result, how, { cls = null, formula = false } = {}) {
    return el("div", { class: cls },
      el("dt", { text: label }),
      el("dd", null, result === null ? null : el("span", { class: "res", text: result }), el("span", { class: result === null ? "none" : formula ? "how formula" : "how", text: how })));
  }
  const kwhOf = (ms) => ((ms / HOUR_MS) * ENERGY_W) / 1000;
  // Only measured Saved is figured, so the totals above and these move together with the filters and
  // every page loaded. Older runs and commands without both timings add nothing, and say so.
  function renderWorth(t) {
    const section = byId("worth");
    section.hidden = Boolean(single) || store.size === 0;
    if (section.hidden) return;
    const sums = byId("sums");
    if (!t.runs) {
      sums.replaceChildren(sumLine("Saved", null, "No run attempts in view, so there is nothing to estimate."));
      return;
    }
    const lines = [];
    const left = [t.left ? plural(t.left, "older run") : null, t.unknown ? plural(t.unknown, "untimed command") : null].filter(Boolean);
    const leftOut = left.length ? `; left out: ${left.join(", ")}` : "";
    if (t.measured) {
      const hours = hoursOf(t.realized);
      const energy = kwhOf(t.realized);
      lines.push(
        sumLine("Saved", `${hours}\u00a0h`, `${dur(t.realized)} across ${plural(t.measured, "measured run")} in view${leftOut}`),
        sumLine("Energy", kwhText(energy), `${hours} h × ${ENERGY_W} W ÷ 1,000`, { formula: true }),
        sumLine("Carbon", co2Text(energy * GRID_G), `${sig(energy, 3)} kWh × ${GRID_G} g CO2e/kWh`, { formula: true }));
    } else {
      // Runs whose commands could not be paired measured nothing, and the commands left without both timings
      // are still named beside it, as they are when other runs were measured. Never 0 h, 0 kWh or 0 g.
      lines.push(
        sumLine("Saved", null, `Not measured: no Full and Stooped timings in view${t.unpairedRuns ? leftOut : ""}`),
        sumLine("Energy", null, "Not estimated: no measured Saved in view"),
        sumLine("Carbon", null, "Not estimated: no measured Saved in view"));
    }
    if (t.projected > 0) {
      const energy = kwhOf(t.projected);
      lines.push(sumLine("Historical shadow estimate", `${kwhText(energy)} · ${co2Text(energy * GRID_G)}`,
        `The same averages applied to ${hoursOf(t.projected)} h of historical shadow estimate. Not included above.`, { cls: "aside" }));
    }
    sums.replaceChildren(...lines);
  }

  // ---------- one run attempt: in the run list, and on its own page ----------
  function sourceCell(r, names) {
    const u = r.run;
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
  const costOfRun = (r) => ({ usd: usdOf(r), priced: pricedOf(r), realized: savedOf(r), unknown: r.savings.unknown, measured: measuredOf(r) ? 1 : 0 });
  function costFigure({ usd: usdMicros, priced, realized, unknown, measured }) {
    if (!measured) return el("span", { class: "na", title: "No Full and Stooped timings: left out of the totals", text: "Not measured" });
    if (realized === 0) {
      return unknown
        ? el("span", { class: "na", title: `${plural(unknown, "command")} without both timings: no measured saving to price`, text: "Not measured" })
        : el("span", { class: "num soft", title: "Nothing saved", text: money(0) });
    }
    if (priced === 0) return el("span", { class: "na", title: `${exact(realized)} with no published rate`, text: "Not priced" });
    const part = priced < realized;
    return [
      el("span", { class: "num", title: `${microsText(usdMicros)} for ${exact(priced)} of priced time${usdMicros === 0 ? ": rounds to $0, a free rate or under a millionth" : ""}${part ? `; ${exact(realized - priced)} not priced` : ""}`, text: money(usdMicros) }),
      part ? el("span", { class: "vh", text: ` for ${share(priced, realized)} of Saved` }) : null,
      part ? el("span", { class: "cov", "aria-hidden": "true", vars: { "--w": `${(priced / realized) * 100}%` } }) : null,
    ];
  }
  // A run's Full and Stooped bars, on the scale of the largest run in view.
  function compareCell(r, max) {
    const c = cmpOf(r);
    if (!c || !c.matched) return el("span", { class: "na", title: c ? "No command in this attempt has both timings" : "An older record: no Full and Stooped timings", text: c ? "Not paired" : "Older record" });
    const w = (v) => `${max > 0 && v > 0 ? Math.max(0.6, (v / max) * 100) : 0}%`;
    return el("span", { class: "duo", title: `Full ${dur(c.without_ms)}, Stooped ${dur(c.with_ms)}; ${pairedText(c.matched, c.unmatched)}` },
      el("span", { class: "vh", text: `Full ${dur(c.without_ms)}, Stooped ${dur(c.with_ms)}` }),
      el("span", { class: "duo-wo", "aria-hidden": "true", vars: { "--w": w(c.without_ms) } }),
      el("span", { class: "duo-wi", "aria-hidden": "true", vars: { "--w": w(c.with_ms) } }));
  }
  function gapsCell(r) {
    const s = r.savings;
    const parts = [];
    if (s.unknown) parts.push(`${count(s.unknown)} untimed`);
    if (s.unverified) parts.push(`${count(s.unverified)} unverified`);
    if (s.conflicts) parts.push(`${count(s.conflicts)} conflicting`);
    const n = unread(r.totals);
    if (n) parts.push(`${count(n)} of ${plural(r.totals.jobs, "job")} not fully read`);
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
      title: `${iso(u.started_at)}. ${isOpen ? "Close" : "Open"} this run attempt.`, data: { key: k },
      on: { click: () => choose(isOpen ? null : k, { focus: k }) },
    }, chevron(), stamp(u.started_at));
    const github = external(gh(`actions/runs/${u.id}/attempts/${u.attempt}`), "GitHub");
    return el("tr", { class: `run${isOpen ? " open" : ""}`, id: rowId(k), data: { key: k } },
      el("td", { class: "c-when" }, toggle),
      el("td", { class: "c-run" }, el("span", { class: "m-label", text: "Run " }),
        base ? el("a", { class: "mono", href: pageOf(u), title: `The page for run ${u.id}, attempt ${u.attempt}`, text: String(u.id) }) : el("span", { class: "mono", text: String(u.id) }),
        el("span", { class: "sub" }, `attempt ${u.attempt} · `, github)),
      el("td", { class: "c-source" }, sourceCell(r, names)),
      el("td", { class: "c-result" }, el("span", { class: `res-mark ${u.conclusion}`, text: RESULT_TEXT[u.conclusion] })),
      el("td", { class: "c-cmp" }, compareCell(r, cmax)),
      el("td", { class: "c-cost" }, el("span", { class: "m-label", text: "Est. cost " }), costFigure(costOfRun(r))),
      el("td", { class: "c-saved" },
        el("span", { class: "m-label", text: "Saved " }),
        measuredOf(r)
          ? el("span", { class: "num", title: `${exact(s.realized_ms)}: ${dur(s.planner_ms)} in jobs not launched, ${dur(s.post_launch_ms)} in skipped commands`, text: dur(s.realized_ms) })
          : el("span", { class: "na", title: cmpOf(r) ? "No command in this attempt has both timings: left out of the totals" : "An older record: its own figure is shown in its details and left out of the totals", text: "Not measured" }),
        s.unknown ? el("span", { class: "gapnote", title: `${plural(s.unknown, "command")} without both timings: ${s.unknown === 1 ? "its" : "their"} time is unknown and left out of Saved, and the rest of this run still counts.`, text: `${count(s.unknown)} untimed, left out` }) : null),
      shadow ? el("td", { class: "c-shadow" }, el("span", { class: "m-label", text: "Historical shadow " }), el("span", { class: s.projected_ms ? "num" : "num soft", title: exact(s.projected_ms), text: dur(s.projected_ms) })) : null,
      el("td", { class: "c-gaps" }, gapsCell(r)));
  }

  function facts(title, rows, cls = null) {
    return el("section", { class: cls }, el("h4", { text: title }), el("dl", null, rows.map(([label, value, rowCls]) => el("div", { class: rowCls ?? null }, el("dt", { text: label }), el("dd", null, value)))));
  }
  // Saved, in its two parts. An older record keeps its own figure here, apart and not counted.
  function avoidedFacts(r) {
    const s = r.savings;
    const old = !cmpOf(r);
    const aside = [
      s.projected_ms ? ["Historical shadow estimate, not added", dur(s.projected_ms), "aside"] : null,
      s.projected_ms || s.overlap_commands ? ["Counted once, as skips", count(s.overlap_commands)] : null,
    ];
    // Nothing paired: Saved is not measured, so no zero stands in for it. A measured zero shows 0 s.
    if (!old && !measuredOf(r)) return facts("Saved", [["Total saved", el("span", { class: "na", text: "Not measured" }), "sum"], ...aside].filter(Boolean));
    return facts(old ? "Older measure, not counted" : "Saved", [
      ["Jobs not launched", dur(s.planner_ms)],
      ["Commands skipped", dur(s.post_launch_ms)],
      [old ? "Older figure" : "Total saved", dur(s.realized_ms), old ? "aside" : "sum"],
      ...aside,
    ].filter(Boolean), old ? "old" : null);
  }
  function costFacts(r) {
    const c = r.v === 2 ? r.cost : null;
    const s = r.savings;
    return facts("Estimated cost saved", [
      ["Total", costFigure(costOfRun(r)), "sum"],
      measuredOf(r) ? ["Priced time", dur(pricedOf(r))] : null,
      measuredOf(r) ? ["Saved, not priced", dur(unpricedOf(r))] : null,
      s.projected_ms ? ["Historical shadow, priced", c && c.projected_priced_ms ? `${money(c.projected_usd_micros)} for ${dur(c.projected_priced_ms)}` : "not priced", "aside"] : null,
      s.projected_ms ? ["Historical shadow, not priced", dur(c ? c.projected_unpriced_ms : s.projected_ms), "aside"] : null,
    ].filter(Boolean));
  }
  // Full and Stooped for one attempt: the two bars and what they cover.
  function compareFacts(r) {
    const c = cmpOf(r);
    const box = el("section", { class: "cmp-facts" }, el("h4", { text: "Full and Stooped" }));
    if (!c || !c.matched) {
      box.append(el("p", { class: "soft", text: c ? "Not measured: no command in this attempt has both timings." : "Not measured: an older record with no Full and Stooped timings." }));
      return box;
    }
    box.append(pairBars(c.without_ms, c.with_ms, { small: true }),
      el("p", { class: "cmp-line" }, el("b", { text: `Saved ${dur(r.savings.realized_ms)}` }), ` ${ofFull(r.savings.realized_ms, c.without_ms)}. ${pairedText(c.matched, c.unmatched)}.`));
    return box;
  }
  function evidenceFacts(s) {
    return facts("Evidence", [
      ["Commands without both timings", count(s.unknown)],
      ["Unverified planner receipts", count(s.unverified)],
      ["Conflicting receipts", count(s.conflicts)],
    ]);
  }
  function jobsFacts(t) {
    const kinds = [["tracked", "Read in full"], ["partial", "Partly read"], ["unavailable", "No readable record"], ["untracked", "Not run by Stoop"], ["not_run", "Did not run"], ["pending", "Still running when reported"]];
    const bar = el("div", { class: "jobsbar", role: "img", "aria-label": kinds.map(([k, label]) => `${label}: ${count(t[k])}`).join(", ") },
      kinds.filter(([k]) => t[k] > 0).map(([k]) => el("span", { class: `j-${k}`, vars: { "flex-grow": String(t[k]) } })));
    return el("section", null, el("h4", { text: `Jobs (${count(t.jobs)})` }), bar,
      el("dl", null, kinds.map(([k, label]) => el("div", null, el("dt", { text: label }), el("dd", { text: count(t[k]) })))));
  }
  function commandFacts(t) {
    return facts(`Commands (${count(t.commands)})`, [
      ["Skipped", count(t.skipped)],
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
  function commandTable(r, heading) {
    if (r.commands === null) return el("p", { class: "cmd-note", text: "Command detail was not published for this run attempt." });
    if (!r.commands.length) return el("p", { class: "cmd-note", text: "This run attempt published command detail, and it listed no commands." });
    const paired = r.commands.some(pairOf);
    const weight = (c) => Math.max(c.without_ms ?? 0, c.ms ?? 0, c.prior_ms ?? 0);
    const list = r.commands.slice().sort((a, b) => weight(b) - weight(a) || a.cmd.localeCompare(b.cmd));
    const time = (v) => (v === null ? el("span", { class: "soft", text: "not recorded" }) : el("span", { title: exact(v), text: dur(v) }));
    const top = paired ? Math.max(1, ...list.filter(pairOf).map((c) => c.without_ms)) : 1;
    const w = (v) => `${v > 0 ? Math.max(0.6, (v / top) * 100) : 0}%`;
    // With pairs, each command shows the same three figures as the totals; without, what was recorded.
    const head = paired ? ["Command digest", "Outcome", "Full", "Stooped", "Saved"] : ["Command digest", "Outcome", "Ran for", "Lookup", "Recorded duration"];
    const cells = (c) => {
      if (!paired) return [el("td", { class: "num" }, time(c.ms)), el("td", { class: "num" }, time(c.lookup_ms)), el("td", { class: "num" }, time(c.prior_ms))];
      const p = pairOf(c);
      if (!p) return [el("td", { class: "num soft", text: "not paired" }), el("td", { class: "num soft", text: "not paired" }), el("td", { class: "num soft", text: "unknown" })];
      return [
        el("td", { class: "num" }, time(p.without_ms)),
        el("td", { class: "num" }, time(p.with_ms)),
        el("td", { class: "num diff" },
          el("span", { title: exact(p.without_ms - p.with_ms), text: dur(p.without_ms - p.with_ms) }),
          el("span", { class: "duo-wo", "aria-hidden": "true", vars: { "--w": w(p.without_ms) } }),
          el("span", { class: "duo-wi", "aria-hidden": "true", vars: { "--w": w(p.with_ms) } })),
      ];
    };
    return el("div", { class: "cmd-table" },
      el(heading, { text: `Command timing (${plural(r.commands.length, "command")})` }),
      el("p", { class: "cmd-note", text: `Digests only; names never reach the report.${paired ? " A command that ran did the same work either way, so its Full and Stooped match. Unpaired commands are left out of both." : " A skipped command's recorded duration is its last run."}${r.truncated ? " Only the first 1,024 commands were published." : ""}` }),
      el("div", { class: "scroll" }, el("table", { class: paired ? "paired" : null },
        el("thead", null, el("tr", null, head.map((h) => el("th", { scope: "col", text: h })))),
        el("tbody", null, list.map((c) => el("tr", null,
          el("td", { class: "mono", title: c.cmd, text: c.cmd.slice(0, 12) }),
          el("td", { text: DECISION_TEXT[c.decision] }),
          cells(c)))))));
  }
  function attemptLinks(r, onPage) {
    const u = r.run;
    return [
      !onPage && base ? el("a", { class: "page-link", href: pageOf(u), text: "Open this attempt's page" }) : null,
      external(gh(`actions/runs/${u.id}/attempts/${u.attempt}`), "Run on GitHub"),
      external(gh(`commit/${u.head_sha}`), "Commit ", el("span", { class: "mono", text: u.head_sha.slice(0, 7) })),
      u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `Pull request #${u.pr_number}`) : null,
      base ? el("a", { href: `${pageOf(u)}/data.json`, download: `${slug}-run-${u.id}-attempt-${u.attempt}.json`, text: "This attempt as JSON" }) : null,
      onPage && base && u.pr_number !== null ? el("a", { href: fromHistory({ query: `#${u.pr_number}` }), text: `Runs for pull request #${u.pr_number}` }) : null,
      onPage && base ? el("a", { href: fromHistory({ workflow: String(u.workflow_id) }), text: "Runs of this workflow" }) : null,
    ].filter(Boolean);
  }
  // What else is loaded beside an attempt: the run's other attempts, and the rest of its pull
  // request, merge queue runs included.
  function related(r) {
    const u = r.run;
    const held = [...store.values()];
    const parts = [];
    const others = held.filter((x) => x.run.id === u.id && x.run.attempt !== u.attempt).sort((a, b) => a.run.attempt - b.run.attempt);
    if (others.length && base) {
      parts.push(el("p", null, `Also loaded from run ${u.id}: `, spaced(others.map((x) => el("a", { href: pageOf(x.run), text: `attempt ${x.run.attempt}` }))), "."));
    }
    if (u.pr_number !== null) {
      const g = tallyOf(held.filter((x) => x.run.pr_number === u.pr_number));
      // Saved covers only the measured attempts, and with none measured there is no Saved to state.
      const saved = !g.measured ? "none of them measured" : g.measured < g.runs ? `${dur(g.realized)} saved between the ${count(g.measured)} measured` : `${dur(g.realized)} saved between them`;
      parts.push(g.runs > 1
        ? el("p", null,
          `Pull request #${u.pr_number} has ${plural(g.runs, "run attempt")} loaded${g.queue ? `, ${count(g.queue)} of them in the merge queue` : ""}, ${saved}. `,
          drill({ query: `#${u.pr_number}` }, `Show only pull request #${u.pr_number}`))
        : el("p", { text: `This is the only run attempt loaded for pull request #${u.pr_number}.` }));
    }
    return parts.length ? el("div", { class: "related" }, el("h4", { text: "Related runs loaded" }), parts) : null;
  }
  function detailFor(r) {
    const u = r.run;
    const k = keyOf(r);
    const panel = el("div", { class: "panel" },
      el("h3", { text: `Run ${u.id}, attempt ${u.attempt}` }),
      el("p", { class: "when", text: `${RESULT_TEXT[u.conclusion]} · ${EVENT_TEXT[u.event]} · started ${stamp(u.started_at, true)} UTC · last updated ${stamp(u.updated_at, true)} UTC` }),
      el("ul", { class: "links" }, attemptLinks(r, false).map((a) => el("li", null, a))),
      compareFacts(r),
      el("div", { class: "facts" }, avoidedFacts(r), costFacts(r), evidenceFacts(r.savings), jobsFacts(r.totals), commandFacts(r.totals)),
      related(r),
      commandTable(r, "h4"));
    return el("tr", { class: "detail", id: `${rowId(k)}-detail` }, el("td", { colspan: shadow ? "9" : "8" }, panel));
  }
  function renderAttempt() {
    const section = byId("attempt");
    const r = single ? store.get(single) ?? null : null;
    section.hidden = r === null;
    const body = byId("attempt-body");
    if (r === null || body.childElementCount) return;
    body.replaceChildren(
      el("div", { class: "block", id: "attempt-summary" },
        el("h3", { text: "Summary" }),
        el("ul", { class: "links" }, attemptLinks(r, true).map((a) => el("li", null, a))),
        el("div", { class: "facts" }, avoidedFacts(r), costFacts(r), evidenceFacts(r.savings), contextFacts(r))),
      el("div", { class: "block", id: "attempt-jobs" },
        el("h3", { text: "Jobs and commands" }),
        el("div", { class: "facts" }, jobsFacts(r.totals), commandFacts(r.totals))),
      el("div", { class: "block", id: "attempt-commands" }, commandTable(r, "h3")));
  }

  function sorter(a, b) {
    // Older records and runs with no paired command, with no Saved of their own in the totals, sort below every
    // measured one, a measured zero included.
    const saved = (r) => (measuredOf(r) ? r.savings.realized_ms : -1);
    if (order.key === "saved") return order.dir * (saved(a) - saved(b)) || -chrono(a, b);
    // Not priced sorts below a priced zero, so "most first" never leads with an unknown.
    const worth = (r) => (pricedOf(r) > 0 || (measuredOf(r) && r.savings.realized_ms === 0 && !r.savings.unknown) ? usdOf(r) : -1);
    if (order.key === "cost") return order.dir * (worth(a) - worth(b)) || -chrono(a, b);
    return order.dir * chrono(a, b);
  }
  function renderLedger(rows) {
    const section = byId("ledger");
    section.hidden = Boolean(single) || store.size === 0;
    if (section.hidden) return;
    const names = workflowNames();
    const sorted = rows.slice().sort(sorter);
    const max = sorted.reduce((m, r) => Math.max(m, cmpOf(r)?.without_ms ?? 0), 0);
    const frag = document.createDocumentFragment();
    for (const r of sorted) {
      frag.append(rowFor(r, max, names));
      if (keyOf(r) === open) frag.append(detailFor(r));
    }
    byId("rows").replaceChildren(frag);
    for (const th of document.querySelectorAll("#runs th")) {
      const button = th.querySelector(".sort");
      if (!button) continue;
      th.setAttribute("aria-sort", button.dataset.sort === order.key ? (order.dir < 0 ? "descending" : "ascending") : "none");
    }
    const empty = byId("empty");
    empty.hidden = rows.length > 0;
    empty.replaceChildren(...(rows.length ? [] : [
      el("p", null, "No loaded run attempt matches the filters.", next !== null && !stale ? " Older attempts are kept but not loaded yet, so they were not searched." : ""),
      el("button", { type: "button", class: "quiet", on: { click: clearFilters } }, "Clear filters"),
    ]));
    byId("ledger-note").textContent = `${plural(rows.length, "run attempt")}${filtering() ? ` of ${count(store.size)} loaded` : ""}. Open a row for its jobs, commands and cost.`;
  }

  function choose(k, { focus = null, scroll = false } = {}) {
    open = k;
    renderLedger(current.rows);
    for (const g of document.querySelectorAll("#plot-runs .slot")) g.classList.toggle("sel", g.dataset.key === k);
    const target = focus ?? k;
    if (target === null) return;
    const row = byId(rowId(target));
    if (!row) return;
    if (scroll) row.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    row.querySelector(".toggle")?.focus({ preventScroll: true });
  }

  // ---------- keyboard focus across a redraw ----------
  // A page of older runs redraws the report behind a reader who may be on one of its links or buttons, and the
  // nodes drawn again are new ones. The control that had focus is found again inside the nearest block that
  // keeps its id (a row, a run's details, a breakdown, the strip): by its kind, its address and its class, and
  // its place among the controls that look the same. A control that is no longer drawn leaves focus where the
  // browser puts it, and one that is not redrawn is never touched.
  const lookOf = (node) => `${node.localName}|${node.getAttribute("href") ?? ""}|${node.getAttribute("class") ?? ""}`;
  const alike = (home, node) => [...home.querySelectorAll(node.localName)].filter((x) => lookOf(x) === lookOf(node));
  let redrawing = false;
  function keepFocus(draw) {
    if (redrawing) return draw();
    const at = document.activeElement;
    const home = at && !at.id && byId("main")?.contains(at) ? at.parentElement.closest("[id]") : null;
    const held = home ? { at, home: home.id, nth: alike(home, at).indexOf(at) } : null;
    redrawing = true;
    try {
      draw();
    } finally {
      redrawing = false;
    }
    if (!held || held.at.isConnected) return;
    const now = byId(held.home);
    if (now) alike(now, held.at)[held.nth]?.focus({ preventScroll: true });
  }

  // ---------- everything ----------
  function renderAll() {
    keepFocus(drawAll);
  }
  function drawAll() {
    const rows = [...store.values()].filter(matches);
    const t = sum(rows);
    current = { rows, t };
    shadow = t.projected > 0;
    for (const node of document.querySelectorAll("[data-shadow]")) node.hidden = !shadow;
    byId("runs").classList.toggle("with-shadow", shadow);
    const has = store.size > 0;
    byId("nothing").hidden = Boolean(single) || has || next !== null;
    byId("overview").hidden = Boolean(single) || (!has && next === null);
    byId("filters").hidden = !has || Boolean(single);
    byId("f-clear").disabled = !filtering();
    byId("statement").hidden = !has;
    renderBand(t, rows);
    renderWindow(rows);
    renderCovers(rows, t);
    renderTally(t);
    renderCoverage();
    renderFiltered(rows);
    renderWhere(rows, t);
    renderCharts(rows, t);
    renderWorth(t);
    renderLedger(rows);
    renderAttempt();
    renderSections();
  }

  const form = byId("filters");
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("reset", (event) => {
    event.preventDefault();
    clearFilters();
  });
  byId("f-source").addEventListener("change", (event) => { filter.source = event.target.value; changed(); });
  byId("f-workflow").addEventListener("change", (event) => { filter.workflow = event.target.value; changed(); });
  byId("f-query").addEventListener("input", (event) => { filter.query = event.target.value.slice(0, 200); changed(); });
  byId("f-gaps").addEventListener("change", (event) => { filter.gaps = event.target.checked; changed(); });
  byId("f-unpriced").addEventListener("change", (event) => { filter.unpriced = event.target.checked; changed(); });
  for (const button of document.querySelectorAll("#runs .sort")) {
    button.addEventListener("click", () => {
      const key = button.dataset.sort;
      order = { key, dir: order.key === key ? -order.dir : -1 };
      renderLedger(current.rows);
    });
  }

  if (mode === "private" && base) {
    const out = byId("signout");
    out.hidden = false;
    out.addEventListener("click", async () => {
      out.disabled = true;
      let done = false;
      try {
        const response = await fetch("/auth/logout", { method: "POST", credentials: "same-origin", referrerPolicy: "same-origin", redirect: "manual", cache: "no-store" });
        done = response.type === "opaqueredirect" || response.ok;
      } catch {
        done = false;
      }
      if (done) {
        gone = true;
        watch.disconnect();
        spy.disconnect();
        fit.disconnect();
        store.clear();
        byId("stoop-data")?.remove();
        byId("main").replaceChildren(el("p", { class: "fatal notice", role: "status" }, "You are signed out, and this page no longer holds the report. ",
          el("a", { href: `/auth/login?return=${encodeURIComponent(location.pathname)}`, text: "Sign in again" })));
        out.hidden = true;
        return;
      }
      out.disabled = false;
      byId("coverage").append(el("span", { role: "status", text: "Signing out did not work. Try again." }));
    });
  }

  const fit = new ResizeObserver(measureStrip);
  fit.observe(byId("sections"));

  let width = 0;
  const watch = new ResizeObserver(() => {
    const host = byId("plot-days");
    if (!host || byId("trend")?.hidden) return;
    const w = host.clientWidth;
    if (w === width) return;
    width = w;
    renderCharts(current.rows, current.t);
  });
  watch.observe(byId("plot-days"));

  const start = readHash();
  if (start.filter && !single) Object.assign(filter, start.filter);
  renderHeading();
  renderFilterOptions();
  byId("f-query").value = filter.query;
  byId("f-gaps").checked = filter.gaps;
  byId("f-unpriced").checked = filter.unpriced;
  renderAll();
  width = byId("plot-days").clientWidth;
  keep();
  window.addEventListener("popstate", arrive);
  window.addEventListener("hashchange", arrive);
  if (start.section) requestAnimationFrame(() => show(start.section));
  // The first page is drawn. Older ones follow on their own.
  if (!single && base) autoLoad();
})();
