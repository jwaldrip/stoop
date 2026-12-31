// The hosted report service, standing in for collector/internal/hosted where there is none: behind the browser
// tests, and inside the offline preview. It answers the same questions the same way, from records held here:
// parseReportQuery and summarize (rollup.go), and the parts of the page and data.json routes that a page can see
// (http.go). hosted-dashboard.browser.test.mjs compares it with the Go rollup itself, view for view.
//
// The page never holds any of this. It draws one answer and asks for the next, so nothing here may be copied into
// dashboard.js. reportBackend takes no import and names nothing outside itself, so the preview can carry its source
// into its own document.
//
//   rows:  every kept record, as the service stores it, with the branch and workflow name GitHub gives it now, or
//          null where GitHub gives none.
//   now:   the service's clock, in Unix seconds.
//   badge: what Stoop Metrics says of the README badge when the page asks for its report (metrics.go): its reading, null
//          when no CI job has reported, or false when it does not answer. Left out, the service has no such reader, as
//          an older one has none, and its page says nothing of it.
//   provider: whose CI a project outside GitHub runs on, as the service describes it (projectProvider in
//          project_runs.go), and left out for a repository on GitHub. Its rows are the service's project rows. Two of
//          them never start in the same second here: the service orders those by a number it keeps to itself.
export function reportBackend({ repo, mode, rows, now, badge, provider = null }) {
  const PAGE_SIZE = 20;
  const GROUPS = 8;
  const MAX_SAFE = Number.MAX_SAFE_INTEGER;
  const COUNTED = ["jobs", "tracked", "partial", "unavailable", "untracked", "not_run", "pending", "commands", "skipped", "ran", "exited_early", "failed", "command_ms", "lookup_ms", "runner_ms"];
  const SUMMED = ["runs", "realized", "planner", "post", "projected", "overlap", "unknown", "unverified", "conflicts", "usd", "priced", "unpriced", "pusd", "ppriced", "punpriced", "gappy",
    "interrupted", "interrupted_unknown", "unpricedRuns", "dark", "attention", "without", "with", "matched", "unmatched", "measured", "unpairedRuns", "left", "jobs_recorded", "legacy_priced_ms", "legacy_usd_micros"];
  // What Namespace charges past the minutes a plan includes, in millionths of a dollar a minute (overageV2, schema.go).
  const OVERAGE = { "namespace-linux-amd64-2x4": 3000, "namespace-linux-amd64-4x8": 6000, "namespace-linux-amd64-8x16": 12000 };
  const today = Math.floor(now / 86400);
  const keyOf = (r) => (provider ? r.key : `${r.run.id}/${r.run.attempt}`);
  const chrono = (a, b) => a.run.started_at - b.run.started_at || (provider ? 0 : a.run.attempt - b.run.attempt || a.run.id - b.run.id);
  const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const blank = () => ({ source: "all", workflow: "all", q: "", gaps: false, interrupted: false, unpriced: false, sort: "started", dir: "desc", page: 1 });

  const measured = (r) => r.v === 2 && r.comparison !== undefined && r.comparison.matched > 0;
  const interrupted = (r) => r.run.conclusion === "cancelled" && r.totals.partial > 0 &&
    r.savings.unverified + r.savings.conflicts + r.totals.unavailable + r.totals.pending === 0;
  const gap = (r) => !interrupted(r) && r.savings.unknown + r.savings.unverified + r.savings.conflicts + r.totals.partial + r.totals.unavailable + r.totals.pending > 0;
  const passes = (r, q) => (q.source === "all" || r.run.ref_kind === q.source) && (q.workflow === "all" || String(r.run.workflow_id) === q.workflow) &&
    (!q.gaps || gap(r)) && (!q.interrupted || interrupted(r)) && (!q.unpriced || (measured(r) && r.cost.unpriced_ms > 0));
  // One attempt's Namespace sizes at those rates, each rounded down on its own, and how much more they come to. Null for
  // an attempt with none: one with no size recorded keeps its amount, and is not priced again.
  function overageOf(r) {
    if (!measured(r) || r.cost.rates !== "stoop-rates/2") return null;
    const sizes = (r.breakdown?.classes ?? []).filter((x) => x.class in OVERAGE);
    if (!sizes.length) return null;
    const classes = sizes.map((x) => ({ ...x, usd_micros_per_minute: OVERAGE[x.class], usd_micros: Number((BigInt(x.realized_ms) * BigInt(OVERAGE[x.class])) / 60000n) }));
    return { added: classes.reduce((a, x) => a + x.usd_micros, 0) - sizes.reduce((a, x) => a + x.usd_micros, 0), classes };
  }
  // A search looks at the run number, the pull request, the start of the commit and the branch name. A project's looks
  // at its run's own key too, by its start when that is an ID, and takes GitLab's mark for a merge request.
  const wanted = (raw) => (provider ? raw.trim().replace(/^!/, "") : raw).trim().toLowerCase().replace(/^#/, "");
  function found(r, text, branch) {
    if (text === "") return true;
    if (provider) {
      return r.key === text || String(r.run.pr_number) === text ||
        (text.length >= 4 && ((r.key.length === 36 && r.key.startsWith(text)) || (r.commit ?? "").startsWith(text))) || (branch !== null && branch.toLowerCase().includes(text));
    }
    if (/^[1-9][0-9]*$/.test(text) && Number(text) <= MAX_SAFE && (String(r.run.id) === text || String(r.run.pr_number) === text)) return true;
    if (text.length >= 4 && r.run.head_sha.startsWith(text)) return true;
    return branch !== null && branch.toLowerCase().includes(text);
  }

  const none = () => ({
    ...Object.fromEntries([...COUNTED, ...SUMMED].map((k) => [k, 0])), first: null, last: null,
    outcomes: { full: 0, stooped: 0, mixed: 0, not_launched: 0, other: 0 }, classes: [], ...(provider ? { shared: 0, net_ms: 0 } : {}),
  });
  // Amounts are added as they came, each already rounded down, and never priced again.
  function merge(classes, x) {
    const held = classes.find((y) => y.class === x.class && y.usd_micros_per_minute === x.usd_micros_per_minute);
    if (held) {
      held.realized_ms += x.realized_ms;
      held.usd_micros += x.usd_micros;
    } else classes.push({ ...x });
    classes.sort((a, b) => order(a.class, b.class) || a.usd_micros_per_minute - b.usd_micros_per_minute);
  }
  // over: the attempt's sizes at overage rates, or null when it has none or the reader did not ask.
  function add(t, r, over) {
    const { totals: j, savings: s } = r;
    const at = r.run.started_at;
    t.first = t.runs ? Math.min(t.first, at) : at;
    t.last = t.runs ? Math.max(t.last, at) : at;
    t.runs += 1;
    if (provider) {
      t.shared += r.shared;
      t.net_ms += r.net_ms;
    }
    for (const k of COUNTED) t[k] += j[k];
    t.overlap += s.overlap_commands;
    t.unknown += s.unknown;
    t.unverified += s.unverified;
    t.conflicts += s.conflicts;
    if (r.breakdown) {
      t.jobs_recorded += 1;
      for (const k of Object.keys(t.outcomes)) t.outcomes[k] += r.breakdown.jobs[k];
    }
    // Historical projections stay apart, even on runs with no comparison.
    t.projected += s.projected_ms;
    if (r.v === 2) {
      t.pusd += r.cost.projected_usd_micros;
      t.ppriced += r.cost.projected_priced_ms;
      t.punpriced += r.cost.projected_unpriced_ms;
    } else t.punpriced += s.projected_ms;
    if (interrupted(r)) {
      t.interrupted += 1;
      t.interrupted_unknown += s.unknown;
    }
    if (gap(r)) {
      t.gappy += 1;
      t.attention += 1;
    }
    if (r.v !== 2 || r.comparison === undefined) {
      t.left += 1;
      return;
    }
    const c = r.comparison;
    t.unmatched += c.unmatched;
    if (c.matched === 0) {
      t.unpairedRuns += 1;
      return;
    }
    t.measured += 1;
    t.matched += c.matched;
    t.without += c.without_ms;
    t.with += c.with_ms;
    t.realized += s.realized_ms;
    t.planner += s.planner_ms;
    t.post += s.post_launch_ms;
    t.usd += r.cost.usd_micros;
    t.priced += r.cost.priced_ms;
    t.unpriced += r.cost.unpriced_ms;
    if (r.cost.unpriced_ms > 0) t.unpricedRuns += 1;
    // Few jobs outside GitHub are given a rate, so having none is no fault there.
    if (!provider && s.realized_ms > 0 && r.cost.priced_ms === 0) {
      t.dark += 1;
      if (!gap(r)) t.attention += 1;
    }
    if (!r.breakdown) {
      t.legacy_priced_ms += r.cost.priced_ms;
      t.legacy_usd_micros += r.cost.usd_micros;
      return;
    }
    for (const x of r.breakdown.classes ?? []) merge(t.classes, x);
    if (!over) return;
    t.overage ??= { added: 0, classes: [] };
    t.overage.added += over.added;
    for (const x of over.classes) merge(t.overage.classes, x);
  }
  // The lines of a breakdown: most saved first, and those that measured nothing last.
  function grouped(list, keyIn, overIn) {
    const groups = new Map();
    for (const r of list) {
      const key = keyIn(r);
      if (key === null) continue;
      if (!groups.has(key)) groups.set(key, { key: String(key), runs: 0, realized: 0, planner: 0, projected: 0, unknown: 0, last: 0, queue: 0, usd: 0, priced: 0, measured: 0 });
      const g = groups.get(key);
      g.runs += 1;
      g.last = Math.max(g.last, r.run.started_at);
      g.projected += r.savings.projected_ms;
      g.unknown += r.savings.unknown;
      if (r.run.ref_kind === "merge_queue") g.queue += 1;
      if (!measured(r)) continue;
      g.measured += 1;
      g.realized += r.savings.realized_ms;
      g.planner += r.savings.planner_ms;
      g.usd += r.cost.usd_micros;
      g.priced += r.cost.priced_ms;
      const over = overIn(r);
      if (over) g.overage_added = (g.overage_added ?? 0) + over.added;
    }
    const rank = (g) => (g.measured ? g.realized : -1);
    const lines = [...groups.values()].sort((a, b) => rank(b) - rank(a) || b.runs - a.runs || b.last - a.last || order(a.key, b.key));
    return { full: lines.length, lines: lines.slice(0, GROUPS) };
  }

  // One answer: every total the filters leave, and the page of runs asked for. A page past the end is the last one.
  // overage: whether it says what Namespace time comes to at overage rates, and orders cost by that. The page itself
  // always does; data.json does for a reader that asks.
  function view(asked = {}, overage = true) {
    const q = { ...blank(), ...asked };
    const text = wanted(q.q);
    const kept = rows.filter((r) => passes(r, q));
    const list = kept.filter((r) => found(r, text, r.branch));
    const over = (r) => (overage && !provider ? overageOf(r) : null);
    const all = none();
    const last30 = none();
    const days = new Map();
    for (const r of list) {
      add(all, r, over(r));
      const day = Math.floor(r.run.started_at / 86400);
      if (day >= today - 29 && day <= today) add(last30, r, over(r));
      if (!days.has(day)) days.set(day, none());
      add(days.get(day), r, over(r));
    }
    const newest = rows.slice().sort(chrono).reverse();
    const sources = {};
    for (const r of rows) sources[r.run.ref_kind] = (sources[r.run.ref_kind] ?? 0) + 1;
    const workflows = provider ? [] : [...new Set(rows.map((r) => r.run.workflow_id))].map((id) => ({ id, name: newest.find((r) => r.run.workflow_id === id && r.workflow !== null)?.workflow ?? null }));
    const label = (w) => (w.name === null ? `workflow ${w.id}` : w.name.toLowerCase());
    workflows.sort((a, b) => order(label(a), label(b)) || a.id - b.id);
    let reading = null;
    for (const r of newest) if (r.badge_snapshot && (reading === null || r.badge_snapshot.as_of > reading.as_of)) reading = r.badge_snapshot;
    const source = grouped(list, (r) => r.run.ref_kind, over);
    const workflow = grouped(provider ? [] : list, (r) => r.run.workflow_id, over);
    const pr = grouped(list, (r) => r.run.pr_number, over);
    const branch = grouped(list, (r) => (r.run.ref_kind === "branch" && r.branch ? r.branch : null), over);
    // Nothing priced, or nothing measured, sorts below a measured zero. Ties are newest first, either way round.
    const value = (r) => (!measured(r) ? -1 : q.sort === "saved" ? r.savings.realized_ms
      : r.cost.priced_ms > 0 || (r.savings.realized_ms === 0 && r.savings.unknown === 0) ? r.cost.usd_micros + (over(r)?.added ?? 0) : -1);
    const way = q.dir === "asc" ? 1 : -1;
    const sorted = list.slice().sort((a, b) => (q.sort === "started" ? way * chrono(a, b) : way * (value(a) - value(b)) || -chrono(a, b)));
    const pages = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
    const page = Math.min(Math.max(q.page, 1), pages);
    const { page: _, ...query } = q;
    if (!query.interrupted) delete query.interrupted;
    return {
      schema: provider ? "stoop.project.history/2" : "stoop.hosted.history/2", repo, mode, ...(provider ? { provider } : {}),
      rows: sorted.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE), page, pages, query,
      summary: {
        today, kept: rows.length, labeled: list.filter((r) => r.branch).length, sources, workflows, all, last30,
        days: [...days].sort(([a], [b]) => a - b).map(([day, totals]) => ({ day, totals })),
        by_source: source.lines, by_workflow: workflow.lines, by_pr: pr.lines, by_branch: branch.lines,
        group_counts: { source: source.full, workflow: workflow.full, pr: pr.full, branch: branch.full }, badge_snapshot: reading,
      },
      // Only a search needs a branch name, and one GitHub does not give cannot be ruled out. A project's jobs name
      // their own, so nothing about them waits on anyone else.
      unlabeled: text === "" || provider ? 0 : kept.filter((r) => !r.branch && !found(r, text, null)).length,
    };
  }
  // The report as its own page carries it. Only there does it say whether its badge reading is the current one: what
  // Stoop Metrics answered takes the place of the newest one published, which stays when it did not answer. data.json
  // never says so, and carries the published one alone.
  function opened(first) {
    if (badge === undefined) return first;
    const { badge_snapshot: published, ...summary } = first.summary;
    return { ...first, summary: { ...summary, badge_snapshot: badge === false ? published : badge, badge_live: badge !== false } };
  }
  const page = (asked = {}) => opened(view(asked));
  // The page an older bookmark opens: from its place in the history, newest first, to the end of the page it is on.
  function placed(offset) {
    const at = Math.min(1 + Math.floor(offset / PAGE_SIZE), Math.max(1, Math.ceil(rows.length / PAGE_SIZE)));
    const whole = page({ page: at });
    return { ...whole, rows: whole.rows.slice(offset - (at - 1) * PAGE_SIZE), offset };
  }

  // A choice as the service reads it, from an address's query and the search header, or null when it refuses it. The
  // page's own address ignores a name it does not know; data.json refuses one.
  function parse(search, header = null, strict = true) {
    const q = blank();
    const params = new URLSearchParams(search);
    for (const key of new Set(params.keys())) {
      const values = params.getAll(key);
      const v = values[0];
      const known = {
        view: () => v === "report",
        page: () => /^[1-9][0-9]{0,15}$/.test(v) && Boolean((q.page = Number(v))),
        source: () => ["all", "pull_request", "merge_queue", "branch", "tag", "other"].includes(v) && Boolean((q.source = v)),
        workflow: () => (v === "all" || (/^[1-9][0-9]{0,15}$/.test(v) && Number(v) <= MAX_SAFE)) && Boolean((q.workflow = v)),
        gaps: () => ["0", "1"].includes(v) && ((q.gaps = v === "1"), true),
        interrupted: () => ["0", "1"].includes(v) && ((q.interrupted = v === "1"), true),
        unpriced: () => ["0", "1"].includes(v) && ((q.unpriced = v === "1"), true),
        sort: () => ["started", "saved", "cost"].includes(v) && Boolean((q.sort = v)),
        dir: () => ["asc", "desc"].includes(v) && Boolean((q.dir = v)),
      }[key];
      if (!known) {
        if (strict) return null;
      } else if (values.length !== 1 || !known()) return null;
    }
    if (header !== null) {
      try {
        q.q = decodeURIComponent(header);
      } catch {
        return null;
      }
      if ([...q.q].length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(q.q)) return null;
    }
    return q;
  }
  // data.json: the report for a page, and the older cursor-less shape for a machine that asks for nothing. rates: the
  // x-stoop-rates header, or null from a reader that sends none and gets the answer it always had.
  function answer(search, header = null, rates = null) {
    if (!new URLSearchParams(search).has("view")) {
      const newest = view();
      return { status: 200, body: { schema: "stoop.hosted.history/1", repo, mode, rows: newest.rows, next: newest.pages > 1 ? "more" : null } };
    }
    const q = rates === null || rates === "overage" ? parse(search, header) : null;
    // A project has no workflow to ask for.
    return q === null || (provider && q.workflow !== "all") ? { status: 400, body: null } : { status: 200, body: view(q, rates === "overage") };
  }
  // One attempt's own page.
  const attempt = (key) => ({
    schema: provider ? "stoop.project.run/1" : "stoop.hosted.history/1", repo, mode, ...(provider ? { provider } : {}), rows: rows.filter((r) => keyOf(r) === key), next: null,
  });
  return { view, page, placed, parse, answer, attempt };
}
