// Live numbers on the home page, read from the stoop metrics collector: the site totals once
// when the page loads, and a project's badge when someone asks for one. Each request is a plain
// GET with no credentials and no added headers. Every number shown comes from a response.
// When the collector is paused, cannot be reached, or answers with something this script does
// not recognize, the page says which and shows no numbers. Responses become text, never markup.
(() => {
  const COLLECTOR = "https://metrics.stoop.build";
  const BADGE_ID = /^[a-z2-7]{26}$/;
  const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;
  const COUNTERS = ["checks", "skipped", "skipped_unknown", "saved_ms", "overhead_ms", "largest_saved_ms", "longest_unchanged_s", "inputs_checked"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const THIN = "\u2009";
  const MINUS = "\u2212";
  const count = new Intl.NumberFormat("en-US");

  // ---- Reading: one GET. It resolves with a state and never throws.
  async function read(path) {
    let response;
    try {
      response = await fetch(COLLECTOR + path, { credentials: "omit" });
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
  const period = (w, projects) => isObject(w) && counters(w) && counters(w.developer)
    && isDay(w.from) && isDay(w.to) && w.from <= w.to
    && whole(w.jobs) && whole(w.jobs_skipping) && w.jobs_skipping <= w.jobs && (!projects || whole(w.projects));
  const stamped = (b) => isObject(b) && b.v === 1 && typeof b.as_of === "string" && Number.isFinite(Date.parse(b.as_of));
  const totalsShape = (b) => stamped(b) && period(b.last_30_days, true) && period(b.since_launch, false)
    && typeof b.since_launch.complete === "boolean" && isDay(b.since_launch.complete_from)
    && whole(b.since_launch.unverified_days) && whole(b.since_launch.pending_days);
  const badgeShape = (b) => stamped(b) && period(b.last_30_days, false);
  // A check that throws on a malformed value counts as a failed check, so the page still settles.
  const fits = (shape, body) => {
    try {
      return shape(body) === true;
    } catch {
      return false;
    }
  };

  // ---- Formatting. A duration is rounded down to the precision it is shown at, so none is overstated.
  function duration(ms) {
    if (ms < 60_000) return `${Math.floor(ms / 1000)}${THIN}s`;
    if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}${THIN}min`;
    const tenths = Math.floor(ms / 360_000);
    if (tenths < 1000) return `${Math.floor(tenths / 10)}.${tenths % 10}${THIN}h`;
    return `${count.format(Math.floor(ms / 3_600_000))}${THIN}h`;
  }
  const signed = (ms) => (ms < 0 ? MINUS + duration(-ms) : duration(ms));
  const many = (n, word) => `${count.format(n)} ${word}${n === 1 ? "" : "s"}`;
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
  const row = (value, text) => el("tr", null, el("td", { class: "num" }, value), el("td", null, text));
  const state = (text) => el("p", { class: "live-state" }, text);
  const asOf = (body) => el("p", { class: "asof" }, `As of ${moment(body.as_of)}.`);

  // A period with no counted jobs and no developer checks has nothing to show.
  const quiet = (w) => w.jobs === 0 && w.developer.checks === 0;

  function saved(w) {
    const text = `Net time saved: ${duration(w.saved_ms)} saved by skips, less ${duration(w.overhead_ms)} of stoop's own time.`;
    return w.skipped_unknown > 0 ? `${text} Skips with no recorded duration count as no saving: ${count.format(w.skipped_unknown)} of them.` : text;
  }

  function developer(w) {
    const d = w.developer;
    if (d.checks === 0) return null;
    return row(signed(d.net_saved_ms), `Net time saved on developer machines, in ${many(d.checks, "check")}, ${count.format(d.skipped)} of them skipped.`);
  }

  // One table, so both periods share their columns. Each period is a row group under its own heading.
  const group = (title, ...rows) => el("tbody", null, el("tr", null, el("th", { colspan: "2", scope: "rowgroup" }, title)), ...rows);

  function ledger(last, since) {
    const groups = [];
    if (!quiet(last)) {
      groups.push(group(`Last 30 days, ${span(last)}`,
        row(signed(last.net_saved_ms), saved(last)),
        row(count.format(last.checks), `Checks, in ${many(last.jobs, "job")}.`),
        row(count.format(last.skipped), `Skipped, in ${many(last.jobs_skipping, "job")}. Each skip hashed its inputs first: ${count.format(last.inputs_checked)} in all.`),
        row(count.format(last.projects), "Projects that reported on two or more of these days."),
        developer(last)));
    }
    if (!quiet(since)) {
      groups.push(group(`Since launch, ${span(since)}`,
        row(signed(since.net_saved_ms), saved(since)),
        row(count.format(since.checks), `Checks, in ${many(since.jobs, "job")}, ${count.format(since.skipped)} of them skipped.`),
        developer(since)));
    }
    return el("table", null, ...groups);
  }

  // Since-launch totals can miss days that expired before they were counted. Say so, and from when they hold.
  function gaps(s) {
    if (s.complete && s.unverified_days === 0 && s.pending_days === 0) return null;
    const parts = [];
    if (s.unverified_days > 0) parts.push(`${many(s.unverified_days, "day")} could not be verified`);
    if (s.pending_days > 0) parts.push(`${many(s.pending_days, "day")} ${s.pending_days === 1 ? "is" : "are"} still being recovered`);
    const detail = parts.length ? `: ${parts.join(", and ")}` : "";
    return el("p", { class: "note" }, `The since-launch totals are incomplete${detail}. Days from ${date(s.complete_from)} on are complete.`);
  }

  function trouble(answer, what) {
    switch (answer.state) {
      case "paused": return `Reading is paused on the collector, so ${what} cannot be shown.`;
      case "busy": return `The collector is busy, so ${what} cannot be shown. Try again in a minute.`;
      case "failed": return `The collector answered HTTP ${answer.status}, so ${what} cannot be shown.`;
      case "unreachable": return `The collector could not be reached, so ${what} cannot be shown.`;
      default: return `The collector's answer could not be read, so ${what} cannot be shown.`;
    }
  }

  // ---- The site totals, read once per page load.
  async function totals(region) {
    region.dataset.state = "loading";
    region.setAttribute("aria-busy", "true");
    region.replaceChildren(state("Reading the totals from the collector."));
    const answer = await read("/v1/totals");
    const body = answer.body;
    if (answer.state === "ok" && fits(totalsShape, body)) {
      const last = body.last_30_days;
      const since = body.since_launch;
      if (quiet(last) && quiet(since)) {
        region.dataset.state = "empty";
        region.replaceChildren(state("No reports counted yet."), ...[gaps(since)].filter(Boolean), asOf(body));
      } else {
        region.dataset.state = "ready";
        const none = quiet(last) ? el("p", null, `No jobs counted in the last 30 days, ${span(last)}.`) : null;
        region.replaceChildren(...[none, ledger(last, since), gaps(since)].filter(Boolean), asOf(body));
      }
    } else {
      region.dataset.state = answer.state === "paused" ? "paused" : "unavailable";
      region.replaceChildren(state(trouble(answer.state === "ok" ? { state: "unreadable" } : answer, "the totals")));
    }
    region.removeAttribute("aria-busy");
  }

  // ---- A project's badge, read when its ID is entered.
  function showBadge(form, result, id, body) {
    const w = body.last_30_days;
    const src = `${COLLECTOR}/b/${id}.svg`;
    const image = el("img", { src, alt: "The stoop badge for this ID" });
    image.addEventListener("error", () => image.replaceWith("The badge image did not load."), { once: true });
    const facts = [];
    if (w.jobs > 0) facts.push(`${signed(w.net_saved_ms)} net saved, from ${many(w.checks, "check")} in ${many(w.jobs, "job")}, ${count.format(w.skipped)} of them skipped.`);
    if (w.developer.checks > 0) facts.push(`On developer machines, ${signed(w.developer.net_saved_ms)} net saved, from ${many(w.developer.checks, "check")}.`);
    form.dataset.state = facts.length ? "ready" : "empty";
    result.replaceChildren(
      el("p", { class: "badge-image" }, image),
      el("p", null, facts.length
        ? `Last 30 days, ${span(w)}: ${facts.join(" ")}`
        : "No reports counted under this ID in the last 30 days. An ID that no project reports under reads the same way."),
      asOf(body),
      el("p", null, "Markdown for a README:"),
      el("pre", null, el("code", null, `[![stoop](${src})](https://stoop.build/)`)));
  }

  function badge(form) {
    const input = form.querySelector("input");
    const button = form.querySelector("button");
    const result = form.querySelector("[data-live-result]");
    let reading = false;
    const say = (name, text) => {
      form.dataset.state = name;
      result.replaceChildren(state(text));
    };
    input.addEventListener("input", () => input.removeAttribute("aria-invalid"));
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (reading) return;
      const id = input.value.trim().toLowerCase();
      if (!BADGE_ID.test(id)) {
        input.setAttribute("aria-invalid", "true");
        say("invalid", "That is not a badge ID. Check it against the format above.");
        input.focus();
        return;
      }
      input.removeAttribute("aria-invalid");
      reading = true;
      button.disabled = true;
      say("loading", "Reading the badge from the collector.");
      const answer = await read(`/b/${id}.json`);
      reading = false;
      button.disabled = false;
      if (answer.state === "ok" && fits(badgeShape, answer.body)) showBadge(form, result, id, answer.body);
      else say(answer.state === "paused" ? "paused" : "unavailable", trouble(answer.state === "ok" ? { state: "unreadable" } : answer, "the badge"));
    });
    form.dataset.state = "idle";
    form.hidden = false;
  }

  function init() {
    const region = document.querySelector('[data-live="totals"]');
    if (region) totals(region);
    const form = document.querySelector('form[data-live="badge"]');
    if (form) badge(form);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
