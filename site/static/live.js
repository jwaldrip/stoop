// Live numbers on the home page come from the collector when the build names one.
// Refresh after each response while visible, and when the page becomes visible again.
// An offline copy asks for nothing. Response values become text, never markup.
(() => {
  const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
  const COUNTERS = ["checks", "skipped", "skipped_unknown", "saved_ms", "overhead_ms", "largest_saved_ms", "longest_unchanged_s", "inputs_checked"];
  const TIMED = ["jobs", "checks", "saved_ms", "overhead_ms", "baseline_ms"];
  const WORK = ["jobs", "baseline_ms", "work_ms"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const THIN = "\u2009";
  const count = new Intl.NumberFormat("en-US");

  // Bound both the response and body read. A stalled collector cannot stop future refreshes.
  async function read(origin, path) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(origin + path, { credentials: "omit", cache: "no-store", signal: controller.signal });
      if (response.status === 410) return { state: "paused" };
      if (response.status === 429) return { state: "busy" };
      if (response.status !== 200) return { state: "failed", status: response.status };
      // The previous counting policy returned the same JSON version, but allowed caching.
      if (response.headers.get("Cache-Control") !== "no-store") return { state: "stale" };
      try {
        return { state: "ok", body: await response.json() };
      } catch {
        return { state: "unreadable" };
      }
    } catch {
      return { state: "unreachable" };
    } finally {
      clearTimeout(timeout);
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
  // Timings cover only the jobs that timed every check. An older collector sends none; a group
  // that is sent must fit inside its period, and with no jobs it holds nothing.
  const timing = (w) => {
    const t = w.timed;
    if (t === undefined) return true;
    return isObject(t) && TIMED.every((k) => whole(t[k])) && Number.isSafeInteger(t.net_saved_ms)
      && t.net_saved_ms === t.saved_ms - t.overhead_ms && t.saved_ms <= t.baseline_ms
      && t.jobs <= w.jobs && t.checks <= w.checks && t.saved_ms <= w.saved_ms && t.overhead_ms <= w.overhead_ms
      && (t.jobs > 0 ? t.jobs <= t.checks : t.checks === 0 && t.saved_ms === 0 && t.overhead_ms === 0 && t.baseline_ms === 0);
  };
  // Full and Stooped cover only the timed jobs that also reported the command work that ran. The
  // collector sends them alongside the timings, never alone; an older one sends no such group. A
  // group that is sent fits inside the timings, Stooped never exceeds Full, and with no jobs it
  // holds nothing.
  const working = (w) => {
    const k = w.work;
    if (k === undefined) return true;
    const t = w.timed;
    return isObject(k) && isObject(t) && WORK.every((key) => whole(k[key]))
      && k.jobs <= t.jobs && k.baseline_ms <= t.baseline_ms && k.work_ms <= k.baseline_ms
      && (k.jobs > 0 || (k.baseline_ms === 0 && k.work_ms === 0));
  };
  // Each period also carries developer counters. Developer machines do not report, so those are
  // checked as part of the shape and never shown.
  const period = (w, projects) => isObject(w) && counters(w) && counters(w.developer)
    && isDay(w.from) && isDay(w.to) && w.from <= w.to
    && whole(w.jobs) && whole(w.jobs_skipping) && w.jobs_skipping <= w.jobs && (!projects || whole(w.projects))
    && timing(w) && working(w);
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
  const many = (n, word) => `${count.format(n)} ${word}${n === 1 ? "" : "s"}`;
  // Saved as a share of Full, in tenths of a percent, from the same jobs' sums. Stooped never
  // exceeds Full, so the share runs from 0 to 1000. It rounds down, so a saving is never
  // overstated, and BigInt keeps 1000 times a large sum exact.
  const share = (k) => (1000n * BigInt(k.baseline_ms - k.work_ms)) / BigInt(k.baseline_ms);
  const tenths = (x) => `${x / 10n}.${x % 10n}`;
  // A headline's width in em, from the widest digit, the point and the percent sign. The style
  // shrinks a long one to fit its column.
  const fit = (text) => [...text].reduce((em, c) => em + (c >= "0" && c <= "9" ? 0.62 : 0.24), 0.5).toFixed(2);
  // A bar's width for `parts` thousandths of Full. A positive figure always leaves a sliver, so a
  // small one is still drawn.
  const width = (parts, ms) => `${ms > 0 ? Math.max(0.6, parts / 10) : 0}%`;
  const date = (text) => {
    const [, y, m, d] = DAY.exec(text);
    return `${Number(d)} ${MONTHS[Number(m) - 1]} ${y}`;
  };
  const span = (w) => `${date(w.from)} to ${date(w.to)}, UTC`;
  const two = (n) => String(n).padStart(2, "0");
  const moment = (iso) => {
    const t = new Date(iso);
    return `${t.getUTCDate()} ${MONTHS[t.getUTCMonth()]} ${t.getUTCFullYear()}, ${two(t.getUTCHours())}:${two(t.getUTCMinutes())}:${two(t.getUTCSeconds())} UTC`;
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

  const LABEL = { last_30_days: "Last 30 days", since_launch: "Since launch" };

  // Full against Stooped, from the jobs that reported both: the share of Full saved, then the three
  // figures on one zero and one scale, so Saved sits under the part of Full that Stooped left. The
  // lead's data-compare names what it shows. Without such jobs, or with no command work in them,
  // it says why, and no other figure stands in for the share.
  function compare(w) {
    const k = w.work;
    const unmeasured = (kind, text) => ({ kind, parts: [el("p", { class: "live-state unmeasured" }, text)] });
    if (k === undefined) return unmeasured("missing", "Full and Stooped timings are not available for this period.");
    const covered = `${count.format(k.jobs)} of ${many(w.jobs, "job")}`;
    if (k.jobs === 0) return unmeasured("none", `Full and Stooped timings are not available for this period: ${covered} had complete timings.`);
    if (k.baseline_ms === 0) return unmeasured("zero", `There is no command work to compare for this period: the ${covered} with complete timings recorded none.`);
    const x = share(k);
    const number = tenths(x);
    const row = (name, label, ms, parts) => el("div", { class: name },
      el("dt", null, label),
      el("dd", null,
        el("span", { class: "track", "aria-hidden": "true" }, el("span", { class: "fill", style: `width:${width(parts, ms)}` })),
        el("span", { class: "v" }, duration(ms))));
    return {
      kind: "ready",
      parts: [
        el("p", { class: "rate", style: `--fit:${fit(number)}` }, number, el("span", { class: "pct" }, "%")),
        el("p", { class: "rate-of" }, `Saved, as a share of Full, across ${covered} with complete timings.`),
        el("dl", { class: "pair" },
          row("full", "Full", k.baseline_ms, 1000),
          row("stooped", "Stooped", k.work_ms, Number(1000n - x)),
          row("saved", "Saved", k.baseline_ms - k.work_ms, Number(x))),
      ],
    };
  }

  // One period: Full against Stooped, the counts of checks, then the ledger of what the checks read.
  function view(name, w) {
    if (quiet(w)) {
      return el("div", { class: "view", "data-period": name },
        state(name === "last_30_days" ? `No jobs counted in the last 30 days, ${span(w)}.` : `No jobs counted since launch, ${span(w)}.`));
    }
    const ran = w.checks - w.skipped;
    const row = (label, value, why) => el("div", null, el("dt", null, label), el("dd", null, value), why ? el("p", { class: "why" }, why) : null);
    const ledger = el("dl", { class: "ledger" },
      name === "last_30_days" ? row("Repositories", count.format(w.projects), "That reported during these days, including their first day.") : null,
      row("Inputs checked", count.format(w.inputs_checked), "A skip compares its recorded inputs before the command runs."),
      row("Longest unchanged", duration(w.longest_unchanged_s * 1000), "The age of the oldest proof a skip used."));
    const { kind, parts } = compare(w);
    const lead = el("div", { class: "lead", "data-compare": kind }, ...parts,
      el("p", { class: "counts" }, `${many(w.checks, "check")} in ${many(w.jobs, "job")}: ${count.format(w.skipped)} skipped and ${count.format(ran)} ran, ${span(w)}.`));
    return el("div", { class: "view", "data-period": name }, lead, ledger);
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
      case "busy": return "The collector is busy, so the totals cannot be shown.";
      case "stale": return "Current totals are unavailable. This page will try again.";
      case "failed": return `The collector answered HTTP ${answer.status}, so the totals cannot be shown.`;
      case "unreachable": return "The collector could not be reached, so the totals cannot be shown.";
      default: return "The collector's answer could not be read, so the totals cannot be shown.";
    }
  }

  // Keep the period controls in place across refreshes, including keyboard focus.
  function ready(region, body, selected, choose) {
    let controls = region.querySelector(".periods");
    if (!controls) {
      const buttons = Object.keys(LABEL).map((name) => el("button", { type: "button", "data-period": name }, LABEL[name]));
      controls = el("div", { class: "periods", role: "group", "aria-label": "Period" }, ...buttons);
      for (const button of buttons) button.addEventListener("click", () => choose(button.dataset.period));
      region.replaceChildren(controls);
    }
    for (const node of [...region.children]) if (node !== controls) node.remove();
    for (const name of Object.keys(LABEL)) {
      const current = view(name, body[name]);
      if (name === "since_launch") current.append(...[gaps(body.since_launch)].filter(Boolean));
      current.hidden = name !== selected;
      region.append(current);
    }
    for (const button of controls.children) button.setAttribute("aria-pressed", String(button.dataset.period === selected));
    region.append(asOf(body));
  }

  // The line under the hero names the 30-day skips, only once they have been read.
  function tick(body) {
    const line = document.querySelector('[data-live="tick"]');
    const w = body.last_30_days;
    if (!line) return;
    if (quiet(w)) {
      line.hidden = true;
      line.replaceChildren();
      return;
    }
    if (!line.querySelector("b")) {
      line.replaceChildren(el("b"), document.createTextNode(""), el("a", { href: "#totals" }, "See the totals"));
    }
    line.firstChild.textContent = `${count.format(w.skipped)} of ${many(w.checks, "check")}`;
    line.childNodes[1].textContent = ` skipped across ${many(w.jobs, "job")} in the last 30 days. `;
    line.hidden = false;
  }

  function totals(region) {
    const origin = region.dataset.collector;
    if (!origin) {
      region.dataset.state = "off";
      region.replaceChildren(
        state("This copy of the site was built without a collector, so it asks for nothing and shows no numbers."),
        el("p", { class: "asof" }, "The published site reads the totals from the collector each time the page loads. ", el("a", { href: "docs/privacy.html#totals" }, "How they are counted")));
      return;
    }
    let selected = "last_30_days";
    let lastGood = null;
    let lastStamp = -Infinity;
    let lastRead = 0;
    let active = false;
    let refreshOnSettle = false;
    let timer;
    const choose = (name) => {
      selected = name;
      for (const button of region.querySelectorAll(".periods button")) button.setAttribute("aria-pressed", String(button.dataset.period === name));
      for (const current of region.querySelectorAll(".view")) current.hidden = current.dataset.period !== name;
    };
    const clearTick = () => {
      const line = document.querySelector('[data-live="tick"]');
      if (line) { line.hidden = true; line.replaceChildren(); }
    };
    const refresh = async () => {
      clearTimeout(timer);
      if (active) { refreshOnSettle = true; return; }
      active = true;
      const started = Date.now();
      const answer = await read(origin, "/v1/totals");
      const body = answer.body;
      if (answer.state === "ok") {
        if (!fits(totalsShape, body)) {
          answer.state = "unreadable";
        } else {
          const stamp = Date.parse(body.as_of);
          // Match the deployment check's clock tolerance. Two quick visibility
          // changes may legitimately read the same second, but a poll may not.
          if (stamp < started - 60_000 || stamp > Date.now() + 60_000 || stamp < lastStamp ||
              (stamp === lastStamp && started - lastRead >= 1000)) {
            answer.state = "stale";
          } else if (stamp > lastStamp) {
            lastStamp = stamp;
            lastRead = started;
          }
        }
      }
      if (answer.state === "ok") {
        if (quiet(body.last_30_days) && quiet(body.since_launch)) {
          lastGood = null;
          region.dataset.state = "empty";
          region.replaceChildren(state("No reports counted yet."), asOf(body));
          clearTick();
        } else {
          lastGood = body;
          region.dataset.state = "ready";
          ready(region, body, selected, choose);
          tick(body);
        }
      } else if (answer.state === "paused") {
        lastGood = null;
        region.dataset.state = "paused";
        region.replaceChildren(state(trouble(answer)));
        clearTick();
      } else {
        region.dataset.state = "unavailable";
        clearTick();
        if (lastGood) {
          ready(region, lastGood, selected, choose);
          region.append(state(`Refresh failed. The totals above are stale; last successful count was ${moment(lastGood.as_of)}.`));
        } else {
          region.replaceChildren(state(trouble(answer)));
        }
      }
      region.removeAttribute("aria-busy");
      active = false;
      if (!document.hidden) {
        if (refreshOnSettle) { refreshOnSettle = false; refresh(); }
        else timer = setTimeout(refresh, 15000);
      } else {
        refreshOnSettle = false;
      }
    };
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) clearTimeout(timer);
      else refresh();
    });
    region.dataset.state = "loading";
    region.setAttribute("aria-busy", "true");
    region.replaceChildren(state("Reading the totals from the collector."));
    refresh();
  }

  function init() {
    const region = document.querySelector('[data-live="totals"]');
    if (region) totals(region);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
