// Live numbers on the home page: the site totals from the stoop metrics collector. The page reads
// them when the build names a collector (data-collector on the totals region), as the published
// build does: one plain GET per page load, with no credentials and no added headers, and every
// number shown comes from the response. An offline copy built without a collector asks for nothing
// and says so. When the collector is paused, cannot be reached, or answers with something this
// script does not recognize, the page says which and shows no numbers. The response becomes text,
// never markup.
(() => {
  const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
  const COUNTERS = ["checks", "skipped", "skipped_unknown", "saved_ms", "overhead_ms", "largest_saved_ms", "longest_unchanged_s", "inputs_checked"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const THIN = "\u2009";
  const MINUS = "\u2212";
  const count = new Intl.NumberFormat("en-US");

  // ---- Reading: one GET. It resolves with a state and never throws.
  async function read(origin, path) {
    let response;
    try {
      response = await fetch(origin + path, { credentials: "omit" });
    } catch {
      return { state: "unreachable" };
    }
    if (response.status === 410) return { state: "paused" };
    if (response.status === 429) return { state: "busy" };
    if (response.status !== 200) return { state: "failed", status: response.status };
    try {
      return { state: "ok", body: await response.json() };
    } catch {
      return { state: "unreadable" };
    }
  }

  // ---- Checking: a response is shown only when it has the shape the collector sends.
  const whole = (v) => Number.isSafeInteger(v) && v >= 0;
  const isObject = (v) => v !== null && typeof v === "object";
  // A real calendar day: an impossible one such as 2026-13-01 makes an invalid Date, which has no ISO form.
  const isDay = (v) => {
    if (typeof v !== "string" || !DAY.test(v)) return false;
    const day = new Date(`${v}T00:00:00Z`);
    return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === v;
  };
  const counters = (m) => isObject(m) && COUNTERS.every((k) => whole(m[k])) && Number.isSafeInteger(m.net_saved_ms)
    && m.skipped <= m.checks && m.skipped_unknown <= m.skipped;
  // Each period also carries developer counters. Developer machines do not report, so those are
  // checked as part of the shape and never shown.
  const period = (w, projects) => isObject(w) && counters(w) && counters(w.developer)
    && isDay(w.from) && isDay(w.to) && w.from <= w.to
    && whole(w.jobs) && whole(w.jobs_skipping) && w.jobs_skipping <= w.jobs && (!projects || whole(w.projects));
  const stamped = (b) => isObject(b) && b.v === 1 && typeof b.as_of === "string" && Number.isFinite(Date.parse(b.as_of));
  const totalsShape = (b) => stamped(b) && period(b.last_30_days, true) && period(b.since_launch, false)
    && typeof b.since_launch.complete === "boolean" && isDay(b.since_launch.complete_from)
    && whole(b.since_launch.unverified_days) && whole(b.since_launch.pending_days);
  // A check that throws on a malformed value counts as a failed check, so the page still settles.
  const fits = (shape, body) => {
    try {
      return shape(body) === true;
    } catch {
      return false;
    }
  };

  // ---- Formatting. A number is rounded down to the precision it is shown at, so none is overstated.
  function duration(ms) {
    if (ms > 0 && ms < 1000) return `${ms}${THIN}ms`;
    if (ms < 60_000) return `${Math.floor(ms / 1000)}${THIN}s`;
    if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}${THIN}min`;
    const tenths = Math.floor(ms / 360_000);
    if (tenths < 1000) return `${Math.floor(tenths / 10)}.${tenths % 10}${THIN}h`;
    return `${count.format(Math.floor(ms / 3_600_000))}${THIN}h`;
  }
  const signed = (ms) => (ms < 0 ? MINUS + duration(-ms) : duration(ms));
  const many = (n, word) => `${count.format(n)} ${word}${n === 1 ? "" : "s"}`;
  // The share of checks skipped, in tenths of a percent, rounded down.
  const rate = (w) => {
    const tenths = w.checks ? Math.floor((1000 * w.skipped) / w.checks) : 0;
    return `${Math.floor(tenths / 10)}.${tenths % 10}`;
  };
  const date = (text) => {
    const [, y, m, d] = DAY.exec(text);
    return `${Number(d)} ${MONTHS[Number(m) - 1]} ${y}`;
  };
  const span = (w) => `${date(w.from)} to ${date(w.to)}, UTC`;
  const two = (n) => String(n).padStart(2, "0");
  const moment = (iso) => {
    const t = new Date(iso);
    return `${t.getUTCDate()} ${MONTHS[t.getUTCMonth()]} ${t.getUTCFullYear()}, ${two(t.getUTCHours())}:${two(t.getUTCMinutes())} UTC`;
  };

  // ---- Building. Text goes in as text nodes only.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs ?? {})) node.setAttribute(name, value);
    node.append(...children.filter((child) => child !== null && child !== undefined));
    return node;
  }
  const state = (text) => el("p", { class: "live-state" }, text);
  const asOf = (body) => el("p", { class: "asof" }, `As of ${moment(body.as_of)}.`);

  // A period with no counted jobs has nothing to show.
  const quiet = (w) => w.jobs === 0;

  function saved(w) {
    const text = `${duration(w.saved_ms)} saved by skips, less ${duration(w.overhead_ms)} of stoop's own time.`;
    return w.skipped_unknown > 0 ? `${text} Skips with no recorded duration count as no saving: ${count.format(w.skipped_unknown)} of them.` : text;
  }

  const LABEL = { last_30_days: "Last 30 days", since_launch: "Since launch" };

  // One period: the share skipped, the split, then the ledger of what it saved.
  function view(name, w) {
    if (quiet(w)) {
      return el("div", { class: "view", "data-period": name },
        state(name === "last_30_days" ? `No jobs counted in the last 30 days, ${span(w)}.` : `No jobs counted since launch, ${span(w)}.`));
    }
    const ran = w.checks - w.skipped;
    const share = w.checks ? (100 * w.skipped) / w.checks : 0;
    const row = (label, value, why) => el("div", null, el("dt", null, label), el("dd", null, value), why ? el("p", { class: "why" }, why) : null);
    const ledger = el("dl", { class: "ledger" },
      row("Net time saved", signed(w.net_saved_ms), saved(w)),
      name === "last_30_days" ? row("Repositories", count.format(w.projects), "That reported on two or more of these days.") : null,
      row("Inputs checked", count.format(w.inputs_checked), "A skip compares its recorded inputs before the command runs."),
      row("Largest single skip", duration(w.largest_saved_ms), "The most time one skipped command saved."),
      row("Longest unchanged", duration(w.longest_unchanged_s * 1000), "The age of the oldest proof a skip used."));
    const parts = [
      el("div", { class: "lead" },
        el("p", { class: "rate" }, rate(w), el("span", { class: "pct" }, "%")),
        el("p", { class: "rate-of" }, `of ${count.format(w.checks)} checks skipped: ${count.format(w.skipped)} skips in ${many(w.jobs, "job")}, ${span(w)}.`),
        el("div", { class: "split", "aria-hidden": "true" }, el("span", { class: "s", style: `width:${share}%` }), el("span", { class: "r", style: `width:${100 - share}%` })),
        el("p", { class: "split-key" }, el("span", null, `${count.format(w.skipped)} skipped`), el("span", null, `${count.format(ran)} ran`))),
      ledger,
    ];
    return el("div", { class: "view", "data-period": name }, ...parts);
  }

  // Since-launch totals can miss days that expired before they were counted. Say so, and from
  // which day they hold.
  function gaps(s) {
    if (s.complete && s.unverified_days === 0 && s.pending_days === 0) return null;
    const parts = [];
    if (s.unverified_days > 0) parts.push(`${many(s.unverified_days, "day")} could not be verified`);
    if (s.pending_days > 0) parts.push(`${many(s.pending_days, "day")} ${s.pending_days === 1 ? "is" : "are"} still being recovered`);
    const detail = parts.length ? `: ${parts.join(", and ")}` : "";
    return el("p", { class: "note" }, `The since-launch totals are incomplete${detail}. Days from ${date(s.complete_from)} on are complete.`);
  }

  function trouble(answer) {
    switch (answer.state) {
      case "paused": return "Reading is paused on the collector, so the totals cannot be shown.";
      case "busy": return "The collector is busy, so the totals cannot be shown. Try again in a minute.";
      case "failed": return `The collector answered HTTP ${answer.status}, so the totals cannot be shown.`;
      case "unreachable": return "The collector could not be reached, so the totals cannot be shown.";
      default: return "The collector's answer could not be read, so the totals cannot be shown.";
    }
  }

  // Two periods, one shown at a time; the buttons switch between them without reading again.
  function ready(region, body) {
    const last = body.last_30_days;
    const since = body.since_launch;
    const views = { last_30_days: view("last_30_days", last), since_launch: view("since_launch", since) };
    views.since_launch.append(...[gaps(since)].filter(Boolean));
    const buttons = Object.keys(views).map((name) => el("button", { type: "button", "data-period": name, "aria-pressed": String(name === "last_30_days") }, LABEL[name]));
    const show = (name) => {
      for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.period === name));
      for (const [key, v] of Object.entries(views)) v.hidden = key !== name;
    };
    for (const b of buttons) b.addEventListener("click", () => show(b.dataset.period));
    region.replaceChildren(el("div", { class: "periods", role: "group", "aria-label": "Period" }, ...buttons), views.last_30_days, views.since_launch, asOf(body));
    show("last_30_days");
  }

  // The line under the hero names the 30-day skips, only once they have been read.
  function tick(body) {
    const line = document.querySelector('[data-live="tick"]');
    const w = body.last_30_days;
    if (!line || quiet(w)) return;
    line.replaceChildren(
      el("b", null, `${count.format(w.skipped)} of ${many(w.checks, "check")}`), ` skipped across ${many(w.jobs, "job")} in the last 30 days. `,
      el("a", { href: "#totals" }, "See the totals"));
    line.hidden = false;
  }

  // ---- The site totals, read once per page load when the build names a collector.
  async function totals(region) {
    const origin = region.dataset.collector;
    if (!origin) {
      region.dataset.state = "off";
      region.replaceChildren(
        state("This copy of the site was built without a collector, so it asks for nothing and shows no numbers."),
        el("p", { class: "asof" }, "The published site reads the totals from the collector each time the page loads. ", el("a", { href: "docs/privacy.html#totals" }, "How they are counted")));
      return;
    }
    region.dataset.state = "loading";
    region.setAttribute("aria-busy", "true");
    region.replaceChildren(state("Reading the totals from the collector."));
    const answer = await read(origin, "/v1/totals");
    const body = answer.body;
    if (answer.state === "ok" && fits(totalsShape, body)) {
      if (quiet(body.last_30_days) && quiet(body.since_launch)) {
        region.dataset.state = "empty";
        region.replaceChildren(state("No reports counted yet."), asOf(body));
      } else {
        region.dataset.state = "ready";
        ready(region, body);
        tick(body);
      }
    } else {
      region.dataset.state = answer.state === "paused" ? "paused" : "unavailable";
      region.replaceChildren(state(trouble(answer.state === "ok" ? { state: "unreadable" } : answer)));
    }
    region.removeAttribute("aria-busy");
  }

  function init() {
    const region = document.querySelector('[data-live="totals"]');
    if (region) totals(region);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
