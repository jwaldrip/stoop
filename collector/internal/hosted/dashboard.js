"use strict";
// stoop reports. The first page of history arrives in the page's own JSON island; older pages come
// from the same path's data.json. Everything is drawn with DOM and SVG nodes, never markup strings,
// and every page of data is checked against the closed record shape before it is used.
(() => {
  const SCHEMA = "stoop.hosted.history/1";
  const MAX_ROWS = 100;
  const MAX_MS = 4320000000000;
  const MAX_COUNT = 1000000;
  const MAX_ID = Number.MAX_SAFE_INTEGER;
  const RUN_CHART_LIMIT = 200;
  const HOUR_MS = 3600000;
  const DAY = 86400;
  const SVGNS = "http://www.w3.org/2000/svg";
  const EVENTS = ["push", "pull_request", "pull_request_target", "merge_group", "schedule", "workflow_dispatch", "other"];
  const REFS = ["pull_request", "merge_queue", "branch", "tag", "other"];
  const CONCLUSIONS = ["success", "failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", "other"];
  const DECISIONS = ["run", "skip", "early", "unknown"];
  const ROW_KEYS = ["v", "mode", "run", "totals", "savings", "commands", "truncated", "branch", "workflow"];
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
  const PAGE = /^\/github\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/runs\/([0-9]+)\/attempts\/([0-9]+))?$/;
  const NUMBER = /^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$/;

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

  // ---------- the record shape ----------
  const isInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
  const isObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  const exactly = (o, keys) => isObject(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
  const isLabel = (v) => v === null || (typeof v === "string" && v.length <= 4096);

  function validRow(r, mode) {
    if (!exactly(r, ROW_KEYS) || r.v !== 1 || r.mode !== mode || typeof r.truncated !== "boolean" || !isLabel(r.branch) || !isLabel(r.workflow)) return false;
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
    if (r.commands === null) return !r.truncated;
    if (!Array.isArray(r.commands) || r.commands.length > 1024 || (r.truncated && r.commands.length !== 1024)) return false;
    return r.commands.every((c) => exactly(c, COMMAND_KEYS) && typeof c.cmd === "string" && DIGEST.test(c.cmd) && DECISIONS.includes(c.decision) &&
      [c.ms, c.lookup_ms, c.prior_ms].every((v) => v === null || isInt(v, 0, MAX_MS)));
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
  const hoursOf = (ms) => decimal(ms / HOUR_MS, ms > 0 && ms < 36000 ? 6 : 4);
  const usd = (v) => new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: v > 0 && v < 1 ? 4 : 2 }).format(v);
  const kwh = (v) => `${decimal(v, v > 0 && v < 1 ? 4 : 2)} kWh`;
  const grams = (v) => (v >= 1000 ? `${decimal(v / 1000, 2)} kg CO2e` : `${decimal(v, v > 0 && v < 10 ? 2 : 0)} g CO2e`);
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

  // ---------- the page's data ----------
  const where = PAGE.exec(location.pathname.replace(/\/+$/, ""));
  let first = null;
  try {
    first = JSON.parse(byId("stoop-data")?.textContent ?? "");
  } catch {
    first = null;
  }
  if (!validHistory(first, where ? `${where[1]}/${where[2]}` : null, null)) {
    const main = byId("main");
    main.replaceChildren(el("p", { class: "fatal", role: "alert", text: "This report's data did not match the expected format, so nothing is shown." }));
    return;
  }
  const repo = first.repo;
  const mode = first.mode;
  const base = where ? `/github/${where[1]}/${where[2]}` : null;
  const single = where && where[3] !== undefined ? `${Number(where[3])}/${Number(where[4])}` : null;
  const slug = repo.replace("/", "-");
  const gh = (path) => `https://github.com/${repo}/${path}`;
  const store = new Map();
  const keyOf = (r) => `${r.run.id}/${r.run.attempt}`;
  let next = first.next;
  // stale: the service refused the cursor for older history (400), so the rows held stay as they are
  // until the reader starts again from the newest page.
  let stale = false;
  let loading = false;
  let loadError = null;
  let open = single;
  let order = { key: "started", dir: -1 };
  const filter = { source: "all", workflow: "all", query: "", gaps: false };
  let current = { rows: [], t: null };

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
    const q = filter.query.trim().toLowerCase().replace(/^#/, "");
    if (q === "") return true;
    if (/^[0-9]+$/.test(q) && (String(r.run.pr_number) === q || String(r.run.id) === q)) return true;
    if (/^[0-9a-f]{4,40}$/.test(q) && r.run.head_sha.startsWith(q)) return true;
    return r.branch !== null && r.branch.toLowerCase().includes(q);
  }
  const filtering = () => filter.source !== "all" || filter.workflow !== "all" || filter.query.trim() !== "" || filter.gaps;

  function sum(rows) {
    const t = { runs: rows.length, realized: 0, planner: 0, post: 0, projected: 0, overlap: 0, unknown: 0, unverified: 0, conflicts: 0, jobs: 0, first: null, last: null };
    for (const k of [...COUNTS, ...TIMES]) t[k] = 0;
    for (const r of rows) {
      const s = r.savings;
      t.realized += s.realized_ms;
      t.planner += s.planner_ms;
      t.post += s.post_launch_ms;
      t.projected += s.projected_ms;
      t.overlap += s.overlap_commands;
      t.unknown += s.unknown;
      t.unverified += s.unverified;
      t.conflicts += s.conflicts;
      t.jobs += r.totals.jobs;
      for (const k of [...COUNTS, ...TIMES]) t[k] += r.totals[k];
      const at = r.run.started_at;
      if (t.first === null || at < t.first) t.first = at;
      if (t.last === null || at > t.last) t.last = at;
    }
    return t;
  }

  // ---------- the band: the total and exactly what it covers ----------
  function renderBand(t, rows) {
    const all = store.size;
    const figure = byId("figure");
    const scope = byId("scope");
    figure.hidden = all === 0;
    byId("saved").textContent = dur(t.realized);
    byId("saved").title = exact(t.realized);
    byId("saved-note").textContent = single ? "estimated command time avoided in this run attempt" : "estimated command time avoided";
    let text;
    if (all === 0) text = "No run attempts have been published for this repository in the last 90 days.";
    else if (single) text = rows.length ? `Run ${rows[0].run.id}, attempt ${rows[0].run.attempt}, started ${stamp(rows[0].run.started_at, true)} UTC.` : "This run attempt is not in the data.";
    else if (!rows.length) text = `No loaded run attempt matches the filters. ${plural(all, "run attempt")} are loaded.`;
    else if (filtering()) text = `Across ${count(rows.length)} of ${plural(all, "loaded run attempt")} that match the filters, started ${span(t.first, t.last)} (UTC).`;
    else text = `Across ${plural(rows.length, "run attempt")} started ${span(t.first, t.last)} (UTC).`;
    if (rows.length && t.unknown) text += ` Another ${plural(t.unknown, "skip or omission", "skips or omissions")} had no recorded duration and ${t.unknown === 1 ? "is" : "are"} not included.`;
    scope.textContent = text;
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
  function line(label, amount, why, opts = {}) {
    return el("div", { class: opts.class ?? null },
      el("dt", { text: label }),
      el("dd", { class: "amt", title: opts.title ?? null, vars: opts.vars ?? null, text: amount }),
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
      [t.partial, "partly read"], [t.unavailable, "with no readable record"], [t.untracked, "without Stoop"],
      [t.not_run, "that did not run"], [t.pending, "still running when reported"],
    ].filter(([n]) => n > 0).map(([n, what]) => `${count(n)} ${what}`);
    const cmdParts = [`${count(t.skipped)} skipped`, `${count(t.ran)} ran${t.failed ? ` (${count(t.failed)} failed)` : ""}`];
    if (t.exited_early) cmdParts.push(`${count(t.exited_early)} exited early`);
    tally.replaceChildren(
      line("Command time avoided", dur(t.realized), "Before jobs started plus after jobs started. An estimate from recorded durations, not runner or elapsed time.", { class: "total", title: exact(t.realized), vars: { "--split": `${split}%` } }),
      line("Before jobs started", dur(t.planner), "Jobs or commands the planner left out before launch, timed by their recorded durations.", { title: exact(t.planner) }),
      line("After jobs started", dur(t.post), "Commands Stoop skipped inside running jobs, timed by their recorded durations.", { title: exact(t.post) }),
      line("Shadow estimate", dur(t.projected), "What the planner in shadow mode would have left out. Those jobs ran, so it is not added.", { class: "muted", title: exact(t.projected) }),
      line("Evidence gaps", count(gaps), gaps
        ? `${plural(t.unknown, "skip or omission", "skips or omissions")} without a recorded duration, ${plural(t.unverified, "planner receipt")} that could not be matched to a job, ${plural(t.conflicts, "receipt")} that disagreed. Their time is unknown or unverified, so it is left out of every total rather than counted as zero.`
        : "Every skip, omission and planner receipt in view was timed and matched."),
      line("Jobs read in full", `${count(t.tracked)} of ${count(t.jobs)}`, `${others.length ? `Also ${others.join(", ")}. ` : ""}Recorded job time in view: ${dur(t.runner_ms)}.`),
      line("Commands", count(t.commands), `${cmdParts.join(", ")}. Time in commands that ran: ${dur(t.command_ms)}. Proof lookups: ${dur(t.lookup_ms)}.`),
    );
  }

  function loadControls() {
    const parts = [];
    if (single) {
      parts.push("This page shows one run attempt.");
      if (base) parts.push(el("a", { href: base, text: "See every run attempt" }));
      return parts;
    }
    const button = (label, action) => el("button", { type: "button", class: "quiet strong", disabled: loading || null, on: { click: action } }, label);
    const problem = loadError && loadError !== "signin" ? el("span", { role: "status", text: loadError }) : null;
    parts.push(`${plural(store.size, "run attempt")} loaded, newest first.`);
    if (stale) {
      parts.push("The report can no longer continue from where this page left off, so no older runs were added and the totals above are unchanged. Reloading replaces them with the newest runs, from which older pages load again.");
      parts.push(problem);
      if (base) parts.push(button(loading ? "Loading the newest runs…" : "Reload from the newest runs", reloadNewest));
    } else if (next === null) {
      parts.push("That is every attempt the report keeps (90 days).");
      parts.push(problem);
    } else {
      parts.push("Older attempts are kept but not loaded yet.");
      parts.push(problem);
      if (base) parts.push(button(loading ? "Loading older runs…" : problem ? "Try again" : "Load older runs", loadOlder));
    }
    if (loadError === "signin") {
      parts.push(el("span", { role: "status" }, "Your session ended. ", el("a", { href: `/auth/login?return=${encodeURIComponent(location.pathname)}`, text: "Sign in again" })));
    }
    if (base) parts.push(el("a", { href: `${base}/data.json`, download: `${slug}-history.json`, text: "Newest page as JSON" }));
    return parts.filter(Boolean);
  }
  // The parts sit in a flex row; the spaces between them only matter to readers of the text.
  const spaced = (parts) => parts.flatMap((part, i) => (i ? [" ", part] : [part]));
  function renderCoverage() {
    byId("coverage").replaceChildren(...spaced(loadControls()));
    byId("more").replaceChildren(...(single ? [] : spaced(loadControls())));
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
    if (page === "refused") stale = true;
    else if (page) {
      add(page.rows);
      next = page.next;
      renderFilterOptions();
    }
    renderAll();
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
    const byDay = new Map();
    for (const r of rows) {
      const d = dayOf(r.run.started_at);
      const e = byDay.get(d) ?? { runs: 0, planner: 0, post: 0, projected: 0 };
      e.runs += 1;
      e.planner += r.savings.planner_ms;
      e.post += r.savings.post_launch_ms;
      e.projected += r.savings.projected_ms;
      byDay.set(d, e);
    }
    const lo = dayOf(t.first);
    const hi = dayOf(t.last);
    const points = [{ d: lo, planner: 0, post: 0, shadow: 0, day: null }];
    let cp = 0;
    let cq = 0;
    let cs = 0;
    for (let d = lo; d <= hi; d += 1) {
      const e = byDay.get(d) ?? null;
      if (e) {
        cp += e.planner;
        cq += e.post;
        cs += e.projected;
      }
      points.push({ d: d + 1, planner: cp, post: cq, shadow: cs, day: e, at: d });
    }
    const top = scale(Math.max(cp + cq, cs, 1)).top;
    const g = sv("g");
    const y = grid(g, f, top);
    const x = (d) => f.left + ((d - lo) / (hi + 1 - lo)) * (f.width - f.left - f.right);
    const area = (lower, upper, cls) => {
      const up = points.map((p) => `${x(p.d).toFixed(1)},${y(upper(p)).toFixed(1)}`);
      const down = points.slice().reverse().map((p) => `${x(p.d).toFixed(1)},${y(lower(p)).toFixed(1)}`);
      return sv("polygon", { class: cls, points: [...up, ...down].join(" ") });
    };
    kids(g, [
      area(() => 0, (p) => p.planner, "a-planner"),
      area((p) => p.planner, (p) => p.planner + p.post, "a-post"),
      sv("polyline", { class: "l-shadow", points: points.map((p) => `${x(p.d).toFixed(1)},${y(p.shadow).toFixed(1)}`).join(" ") }),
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
    const resting = `${span(t.first, t.last)[0].toUpperCase()}${span(t.first, t.last).slice(1)}: ${dur(end.planner + end.post)} avoided, ${dur(end.planner)} before jobs started and ${dur(end.post)} after. Shadow estimate ${dur(end.shadow)}, not added.`;
    readout.textContent = resting;
    const hit = sv("rect", { class: "hit", x: f.left, y: f.top, width: f.width - f.left - f.right, height: f.height - f.top - f.bottom });
    const show = (event) => {
      const box = svg.getBoundingClientRect();
      const px = ((event.clientX - box.left) / box.width) * f.width;
      const d = Math.min(hi, Math.max(lo, Math.floor(lo + ((px - f.left) / (f.width - f.left - f.right)) * (hi + 1 - lo))));
      const p = points.find((q) => q.at === d);
      guide.setAttribute("x1", x(d + 1));
      guide.setAttribute("x2", x(d + 1));
      dot.setAttribute("cx", x(d + 1));
      dot.setAttribute("cy", y(p.planner + p.post));
      guide.setAttribute("visibility", "visible");
      dot.setAttribute("visibility", "visible");
      const that = p.day ? `That day: ${plural(p.day.runs, "run attempt")}, ${dur(p.day.planner + p.day.post)} avoided.` : "No run attempts that day.";
      readout.textContent = `By the end of ${dayText(d, true)}: ${dur(p.planner + p.post)} avoided (${dur(p.planner)} before, ${dur(p.post)} after); shadow estimate ${dur(p.shadow)}. ${that}`;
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
      "aria-label": `Command time avoided to date, by UTC day. ${resting}`,
    }, g);
    host.replaceChildren(svg);
    const days = points.filter((p) => p.day);
    table.replaceChildren(
      el("thead", null, el("tr", null, ["Day (UTC)", "Run attempts", "Avoided that day", "Avoided to date", "Shadow that day"].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", null, days.map((p) => el("tr", null,
        el("td", { text: dayText(p.at, true) }),
        el("td", { class: "num", text: count(p.day.runs) }),
        el("td", { class: "num", text: dur(p.day.planner + p.day.post) }),
        el("td", { class: "num", text: dur(p.planner + p.post) }),
        el("td", { class: "num", text: dur(p.day.projected) })))));
  }

  function runSummary(r) {
    const u = r.run;
    const s = r.savings;
    const ref = u.pr_number !== null ? ` · PR #${u.pr_number}` : r.branch !== null ? ` · ${clip(r.branch)}` : "";
    const untimed = s.unknown ? `; ${plural(s.unknown, "skip")} untimed` : "";
    return `${stamp(u.started_at, true)} UTC · run ${u.id}, attempt ${u.attempt}${ref}: ${dur(s.realized_ms)} avoided (${dur(s.planner_ms)} before, ${dur(s.post_launch_ms)} after); shadow ${dur(s.projected_ms)}${untimed}.`;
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
    const top = scale(Math.max(1, ...shown.map((r) => Math.max(r.savings.realized_ms, r.savings.projected_ms)))).top;
    const g = sv("g");
    const y = grid(g, f, top);
    const plotW = f.width - f.left - f.right;
    const slot = plotW / shown.length;
    const bar = Math.max(1, slot > 8 ? slot * 0.68 : slot > 3 ? slot - 1 : slot);
    const baseY = y(0);
    const resting = list.length > shown.length
      ? `The latest ${count(shown.length)} of ${plural(list.length, "run attempt")} in view, oldest on the left. Select a bar to open it in the ledger.`
      : `${plural(list.length, "run attempt")} in view, oldest on the left. Select a bar to open it in the ledger.`;
    readout.textContent = resting;
    shown.forEach((r, i) => {
      const s = r.savings;
      const k = keyOf(r);
      const x0 = f.left + i * slot;
      const bx = x0 + (slot - bar) / 2;
      const hp = baseY - y(s.planner_ms);
      const hq = baseY - y(s.post_launch_ms);
      const parts = [sv("rect", { class: "hit", x: x0, y: f.top, width: slot, height: f.height - f.top - f.bottom })];
      if (hp > 0) parts.push(sv("rect", { class: "a-planner", x: bx, y: baseY - hp, width: bar, height: hp }));
      if (hq > 0) parts.push(sv("rect", { class: "a-post", x: bx, y: baseY - hp - hq, width: bar, height: hq }));
      if (s.projected_ms > 0) parts.push(sv("rect", { class: "b-shadow", x: bx, y: y(s.projected_ms), width: bar, height: baseY - y(s.projected_ms) }));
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
      "aria-label": `Command time avoided per run attempt, ${resting} Every bar is also a row in the run ledger.`,
    }, g));
  }

  function renderCharts(rows, t) {
    const section = byId("trend");
    section.hidden = Boolean(single) || store.size === 0;
    if (section.hidden) return;
    renderDays(rows, t);
    renderRuns(rows);
  }

  // ---------- what it could be worth ----------
  function reading(id) {
    const input = byId(id);
    const error = byId(`${id}-e`);
    const raw = input.value.trim();
    let state = "ok";
    if (raw === "") state = "empty";
    else if (!NUMBER.test(raw) || !(Number(raw) <= 1e9)) state = "bad";
    if (state === "bad") input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
    error.hidden = state !== "bad";
    return { state, value: state === "ok" ? Number(raw) : null };
  }
  // A result line: the figure, then either the formula that made it or why there is none.
  function sumLine(label, result, how, { cls = null, formula = false } = {}) {
    return el("div", { class: cls },
      el("dt", { text: label }),
      el("dd", null, result === null ? null : el("span", { class: "res", text: result }), el("span", { class: result === null ? "none" : formula ? "how formula" : "how", text: how })));
  }
  function missing(r, what) {
    return r.state === "bad" ? `Not estimated: the ${what} is not a number of 0 or more.` : `Not estimated: no ${what} entered.`;
  }
  function renderWorth(t) {
    const section = byId("worth");
    section.hidden = store.size === 0;
    if (section.hidden) return;
    const price = reading("s-price");
    const watts = reading("s-watts");
    const grid = reading("s-grid");
    const sums = byId("sums");
    if (!t.runs) {
      sums.replaceChildren(sumLine("Command time avoided", null, "No run attempts in view, so there is nothing to estimate."));
      return;
    }
    const h = t.realized / HOUR_MS;
    const hText = `${hoursOf(t.realized)} h`;
    const lines = [sumLine("Command time avoided", `${hText}`, `${dur(t.realized)}, estimated across ${plural(t.runs, "run attempt")} in view${t.unknown ? `; ${plural(t.unknown, "untimed skip or omission", "untimed skips or omissions")} not included` : ""}.`)];
    lines.push(price.state === "ok"
      ? sumLine("Cost", usd(h * 60 * price.value), `${hText} × 60 min/h × ${usd(price.value)} per runner-minute`, { formula: true })
      : sumLine("Cost", null, missing(price, "price per runner-minute")));
    const energy = watts.state === "ok" ? (h * watts.value) / 1000 : null;
    lines.push(energy !== null
      ? sumLine("Energy", kwh(energy), `${hText} × ${decimal(watts.value, 4)} W ÷ 1,000`, { formula: true })
      : sumLine("Energy", null, missing(watts, "power per runner")));
    if (energy !== null && grid.state === "ok") {
      lines.push(sumLine("Carbon", grams(energy * grid.value), `${kwh(energy)} × ${decimal(grid.value, 4)} g CO2e/kWh`, { formula: true }));
    } else {
      lines.push(sumLine("Carbon", null, energy === null ? missing(watts, "power per runner") : missing(grid, "grid intensity")));
    }
    if (t.projected > 0 && (price.state === "ok" || energy !== null)) {
      const hs = t.projected / HOUR_MS;
      const parts = [];
      if (price.state === "ok") parts.push(usd(hs * 60 * price.value));
      if (energy !== null) {
        parts.push(kwh((hs * watts.value) / 1000));
        if (grid.state === "ok") parts.push(grams(((hs * watts.value) / 1000) * grid.value));
      }
      lines.push(sumLine("Shadow estimate", parts.join(" · "), `The same figures applied to ${hoursOf(t.projected)} h of shadow estimate. Not included above.`, { cls: "aside" }));
    }
    sums.replaceChildren(...lines);
  }

  // ---------- the ledger ----------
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
  function commandsCell(t) {
    if (t.commands === 0) return el("span", { class: "soft", text: "None recorded" });
    const rest = [`${count(t.ran)} ran`];
    if (t.exited_early) rest.push(`${count(t.exited_early)} exited early`);
    if (t.failed) rest.push(`${count(t.failed)} failed`);
    return [el("span", { class: "cmds", text: `${count(t.skipped)} of ${count(t.commands)} skipped` }), el("span", { class: "sub", text: rest.join(" · ") })];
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

  function rowFor(r, max, names) {
    const u = r.run;
    const s = r.savings;
    const k = keyOf(r);
    const isOpen = k === open;
    const toggle = el("button", {
      type: "button", class: "toggle", "aria-expanded": String(isOpen), "aria-controls": isOpen ? `${rowId(k)}-detail` : null,
      title: `${iso(u.started_at)}. ${isOpen ? "Close" : "Open"} this run attempt.`, data: { key: k },
      on: { click: () => choose(isOpen ? null : k, { focus: k }) },
    }, chevron(), stamp(u.started_at));
    const width = max > 0 ? (s.realized_ms / max) * 100 : 0;
    const split = s.realized_ms > 0 ? (s.planner_ms / s.realized_ms) * 100 : 0;
    return el("tr", { class: `run${isOpen ? " open" : ""}`, id: rowId(k), data: { key: k } },
      el("td", { class: "c-when" }, toggle),
      el("td", { class: "c-run" }, el("span", { class: "m-label", text: "Run " }), external(gh(`actions/runs/${u.id}/attempts/${u.attempt}`), el("span", { class: "mono", text: String(u.id) })), el("span", { class: "sub", text: `attempt ${u.attempt}` })),
      el("td", { class: "c-source" }, sourceCell(r, names)),
      el("td", { class: "c-result" }, el("span", { class: `res-mark ${u.conclusion}`, text: RESULT_TEXT[u.conclusion] })),
      el("td", { class: "c-cmds" }, commandsCell(r.totals)),
      el("td", { class: "c-saved" },
        el("span", { class: "m-label", text: "Avoided " }),
        el("span", { class: "num", title: `${exact(s.realized_ms)}: ${dur(s.planner_ms)} before jobs started, ${dur(s.post_launch_ms)} after`, text: dur(s.realized_ms) }),
        el("span", { class: `mini${s.realized_ms ? "" : " zero"}`, "aria-hidden": "true", vars: { "--w": `${width}%`, "--split": `${split}%` } }),
        s.unknown ? el("span", { class: "gapnote", title: `${plural(s.unknown, "skip or omission", "skips or omissions")} with no recorded duration: their time is unknown and not included.`, text: `+ ${count(s.unknown)} untimed` }) : null),
      el("td", { class: "c-shadow" }, el("span", { class: "m-label", text: "Shadow " }), el("span", { class: s.projected_ms ? "num" : "num soft", title: exact(s.projected_ms), text: dur(s.projected_ms) })),
      el("td", { class: "c-gaps" }, gapsCell(r)));
  }

  function facts(title, rows) {
    return el("section", null, el("h4", { text: title }), el("dl", null, rows.map(([label, value, cls]) => el("div", { class: cls ?? null }, el("dt", { text: label }), el("dd", { text: value })))));
  }
  function jobsFacts(t) {
    const kinds = [["tracked", "Read in full"], ["partial", "Partly read"], ["unavailable", "No readable record"], ["untracked", "Without Stoop"], ["not_run", "Did not run"], ["pending", "Still running when reported"]];
    const bar = el("div", { class: "jobsbar", role: "img", "aria-label": kinds.map(([k, label]) => `${label}: ${count(t[k])}`).join(", ") },
      kinds.filter(([k]) => t[k] > 0).map(([k]) => el("span", { class: `j-${k}`, vars: { "flex-grow": String(t[k]) } })));
    return el("section", null, el("h4", { text: `Jobs (${count(t.jobs)})` }), bar,
      el("dl", null, kinds.map(([k, label]) => el("div", null, el("dt", { text: label }), el("dd", { text: count(t[k]) })))));
  }
  function commandTable(r) {
    if (r.commands === null) return el("p", { class: "cmd-note", text: "Command detail was not published for this run attempt." });
    if (!r.commands.length) return el("p", { class: "cmd-note", text: "This run attempt published command detail, and it listed no commands." });
    const weight = (c) => Math.max(c.ms ?? 0, c.prior_ms ?? 0);
    const list = r.commands.slice().sort((a, b) => weight(b) - weight(a) || a.cmd.localeCompare(b.cmd));
    const time = (v) => (v === null ? el("span", { class: "soft", text: "not recorded" }) : el("span", { title: exact(v), text: dur(v) }));
    return el("div", { class: "cmd-table" },
      el("h4", { text: `Command timing (${plural(r.commands.length, "command")})` }),
      el("p", { class: "cmd-note", text: `Commands appear as digests: the report never receives their names. A skipped command's recorded duration is the time its proof says it took when it last ran.${r.truncated ? " Only the first 1,024 commands were published for this attempt." : ""}` }),
      el("div", { class: "scroll" }, el("table", null,
        el("thead", null, el("tr", null, ["Command digest", "Outcome", "Ran for", "Lookup", "Recorded duration"].map((h) => el("th", { scope: "col", text: h })))),
        el("tbody", null, list.map((c) => el("tr", null,
          el("td", { class: "mono", title: c.cmd, text: c.cmd.slice(0, 12) }),
          el("td", { text: DECISION_TEXT[c.decision] }),
          el("td", { class: "num" }, time(c.ms)),
          el("td", { class: "num" }, time(c.lookup_ms)),
          el("td", { class: "num" }, time(c.prior_ms))))))));
  }
  function detailFor(r) {
    const u = r.run;
    const s = r.savings;
    const t = r.totals;
    const k = keyOf(r);
    const links = [
      external(gh(`actions/runs/${u.id}/attempts/${u.attempt}`), "Run on GitHub"),
      external(gh(`commit/${u.head_sha}`), "Commit ", el("span", { class: "mono", text: u.head_sha.slice(0, 7) })),
      u.pr_number !== null ? external(gh(`pull/${u.pr_number}`), `Pull request #${u.pr_number}`) : null,
      base && !single ? el("a", { href: `${base}/runs/${u.id}/attempts/${u.attempt}`, text: "Page for this attempt" }) : null,
      base ? el("a", { href: `${base}/runs/${u.id}/attempts/${u.attempt}/data.json`, download: `${slug}-run-${u.id}-attempt-${u.attempt}.json`, text: "This attempt as JSON" }) : null,
    ].filter(Boolean);
    const panel = el("div", { class: "panel" },
      el("h3", { text: `Run ${u.id}, attempt ${u.attempt}` }),
      el("p", { class: "when", text: `${RESULT_TEXT[u.conclusion]} · ${EVENT_TEXT[u.event]} · started ${stamp(u.started_at, true)} UTC · last updated ${stamp(u.updated_at, true)} UTC` }),
      el("ul", { class: "links" }, links.map((a) => el("li", null, a))),
      el("div", { class: "facts" },
        facts("Command time avoided", [
          ["Before jobs started", dur(s.planner_ms)],
          ["After jobs started", dur(s.post_launch_ms)],
          ["Total avoided", dur(s.realized_ms), "sum"],
          ["Shadow estimate, not added", dur(s.projected_ms), "aside"],
          ["Counted once, as skips", count(s.overlap_commands)],
        ]),
        facts("Evidence", [
          ["Without a recorded duration", count(s.unknown)],
          ["Unverified planner receipts", count(s.unverified)],
          ["Conflicting receipts", count(s.conflicts)],
        ]),
        jobsFacts(t),
        facts(`Commands (${count(t.commands)})`, [
          ["Skipped", count(t.skipped)],
          ["Ran", count(t.ran)],
          ["Exited early", count(t.exited_early)],
          ["Failed", count(t.failed)],
          ["Time in commands that ran", dur(t.command_ms)],
          ["Proof lookups", dur(t.lookup_ms)],
          ["Recorded job time", dur(t.runner_ms)],
        ])),
      commandTable(r));
    return el("tr", { class: "detail", id: `${rowId(k)}-detail` }, el("td", { colspan: "8" }, panel));
  }

  function sorter(a, b) {
    if (order.key === "saved") return order.dir * (a.savings.realized_ms - b.savings.realized_ms) || -chrono(a, b);
    return order.dir * chrono(a, b);
  }
  function renderLedger(rows) {
    const section = byId("ledger");
    section.hidden = store.size === 0;
    if (section.hidden) return;
    const names = workflowNames();
    const sorted = rows.slice().sort(sorter);
    const max = sorted.reduce((m, r) => Math.max(m, r.savings.realized_ms), 0);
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
    empty.textContent = rows.length ? "" : "No loaded run attempt matches the filters.";
    byId("ledger-note").textContent = single
      ? "The run attempt this page is about, opened."
      : `${plural(rows.length, "run attempt")}${filtering() ? ` of ${count(store.size)} loaded` : ""}. Open a row for its jobs, commands and links.`;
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

  // ---------- everything ----------
  function renderAll() {
    const rows = [...store.values()].filter(matches);
    const t = sum(rows);
    current = { rows, t };
    const has = store.size > 0;
    byId("filters").hidden = !has || Boolean(single);
    byId("f-clear").disabled = !filtering();
    byId("statement").hidden = !has && next === null;
    renderBand(t, rows);
    renderTally(t);
    renderCoverage();
    renderCharts(rows, t);
    renderWorth(t);
    renderLedger(rows);
  }

  const form = byId("filters");
  form.addEventListener("submit", (event) => event.preventDefault());
  form.addEventListener("reset", (event) => {
    event.preventDefault();
    Object.assign(filter, { source: "all", workflow: "all", query: "", gaps: false });
    byId("f-source").value = "all";
    byId("f-workflow").value = "all";
    byId("f-query").value = "";
    byId("f-gaps").checked = false;
    renderAll();
  });
  byId("f-source").addEventListener("change", (event) => { filter.source = event.target.value; renderAll(); });
  byId("f-workflow").addEventListener("change", (event) => { filter.workflow = event.target.value; renderAll(); });
  byId("f-query").addEventListener("input", (event) => { filter.query = event.target.value; renderAll(); });
  byId("f-gaps").addEventListener("change", (event) => { filter.gaps = event.target.checked; renderAll(); });
  for (const id of ["s-price", "s-watts", "s-grid"]) byId(id).addEventListener("input", () => renderWorth(current.t));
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
        watch.disconnect();
        store.clear();
        byId("main").replaceChildren(el("p", { class: "fatal", role: "status", text: "You are signed out. Reload the page to sign in again." }));
        out.hidden = true;
        return;
      }
      out.disabled = false;
      byId("coverage").append(el("span", { role: "status", text: "Signing out did not work. Try again." }));
    });
  }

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

  renderFilterOptions();
  renderAll();
  width = byId("plot-days").clientWidth;
  if (single) byId(rowId(single))?.querySelector(".toggle")?.setAttribute("aria-current", "page");
})();
