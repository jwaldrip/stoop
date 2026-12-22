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
  // Electricity, emissions and driving are estimates from net hours and three published averages,
  // never a meter reading. The first two are the ones the run reports use: a 2-vCPU Linux runner at
  // half load, 2 x (0.78 + 0.5 x (3.76 - 0.78)) x 1.185 = 5.38 W with data center overhead, and the
  // world's 2025 grid, 458.29 g CO2e per kWh. The third is the US EPA's average passenger vehicle,
  // about 400 g of CO2 a mile. The page names the sources under "How the totals are counted".
  const RUNNER_W = 5.4;
  const GRID_G = 460;
  const CAR_G = 400;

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
  // The headline is the net and names the overhead taken off it, so the three have to agree.
  const counters = (m) => isObject(m) && COUNTERS.every((k) => whole(m[k])) && m.net_saved_ms === m.saved_ms - m.overhead_ms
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
  // Full and Ran cover only the timed jobs that also reported the command work that ran. The
  // collector sends them alongside the timings, never alone; an older one sends no such group. A
  // group that is sent fits inside the timings, Ran never exceeds Full, and with no jobs it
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
    && (w.planned === undefined || (isObject(w.planned) && isDay(w.planned.from)
      && w.planned.from >= w.from && w.planned.from <= w.to && whole(w.planned.saved_ms) && w.planned.saved_ms <= w.saved_ms))
    && timing(w) && working(w);
  const stamped = (b) => isObject(b) && b.v === 1 && typeof b.as_of === "string" && Number.isFinite(Date.parse(b.as_of));
  const totalsShape = (b, requirePlanned) => stamped(b) && period(b.last_30_days, true) && period(b.since_launch, false)
    && (!requirePlanned || (b.last_30_days.planned !== undefined && b.since_launch.planned !== undefined))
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
  // Stoop's own time is a cost, so it rounds up instead.
  function duration(ms, up = false) {
    const cut = up ? Math.ceil : Math.floor;
    if (ms < 0) return `−${duration(-ms, up)}`;
    if (ms > 0 && ms < 1000) return `${ms}${THIN}ms`;
    if (ms < 60_000) return `${cut(ms / 1000)}${THIN}s`;
    if (ms < 3_600_000) return `${cut(ms / 60_000)}${THIN}min`;
    let minutes = cut(ms / 60_000);
    const parts = [];
    for (const [size, unit] of [[525600, "y"], [10080, "w"], [1440, "d"], [60, "h"], [1, "m"]]) {
      const value = Math.floor(minutes / size);
      if (value) parts.push(`${count.format(value)}${unit}`);
      minutes %= size;
    }
    return parts.join(", ");
  }
  const many = (n, word) => `${count.format(n)} ${word}${n === 1 ? "" : "s"}`;
  const figures = (v, digits) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: digits }).format(v);
  // Saved as a share of Full, in tenths of a percent, from the same jobs' sums. Ran never
  // exceeds Full, so the share runs from 0 to 1000. It rounds down, so a saving is never
  // overstated, and BigInt keeps 1000 times a large sum exact.
  const share = (k) => (1000n * BigInt(k.baseline_ms - k.work_ms)) / BigInt(k.baseline_ms);
  const tenths = (x) => `${x / 10n}.${x % 10n}`;
  // A headline's width in em, from the widest digit, the comma or point, and its smaller unit. The
  // style shrinks a long one to fit its column.
  const fit = (number, unit) => [...number].reduce((em, c) => em + (c >= "0" && c <= "9" ? 0.62 : 0.24), 0.2 + unit.length * 0.3).toFixed(2);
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
  const staleSince = (body) => el("p", { class: "asof stale" }, `Refresh failed. The totals below are stale; last successful count was ${moment(body.as_of)}.`);

  // A period with no counted jobs has nothing to show.
  const quiet = (w) => w.jobs === 0 && w.planned !== undefined && w.planned.saved_ms === 0;

  const LABEL = { last_30_days: "Last 30 days", since_launch: "Since launch" };
  const OVER = { last_30_days: "in the last 30 days", since_launch: "since launch" };

  // Reports already included the planner credit. Show it as part of the net, never add it again.
  function headline(name, w) {
    const net = w.net_saved_ms;
    const across = `Across ${many(w.jobs, "reported job")}`;
    const said = [];
    let figure;
    if (net > 0) {
      const text = duration(net);
      const [number, unit = ""] = text.split(THIN);
      const parts = unit ? [number, el("span", { class: "unit" }, THIN + unit)]
        : text.split(", ").flatMap((part, i) => {
          const match = /^([\d,]+)([ywdhm])$/.exec(part);
          return [i ? ", " : "", match[1], el("span", { class: "unit" }, match[2])];
        });
      figure = el("p", { class: "fig", style: `--fit:${fit(number, unit)}` }, ...parts);
      if (w.overhead_ms === 0) {
        said.push(`${across}, with no job overhead recorded.`);
      } else if (net < 60_000) {
        said.push(`${across}, after ${count.format(w.overhead_ms)}${THIN}ms of recorded job overhead.`);
      } else {
        const ownMinutes = Math.floor(w.saved_ms / 60_000) - Math.floor(net / 60_000);
        const own = ownMinutes === 0 ? "under 1m" : duration(ownMinutes * 60_000);
        said.push(`${across}, ${duration(w.saved_ms)} saved before ${own} of recorded job overhead.`);
      }
    } else {
      figure = el("p", { class: "fig none" }, net < 0 ? duration(net, true) : "No net saving");
      if (net < 0) said.push(`${across}, recorded job overhead exceeded the time saved by ${duration(-net, true)}.`);
      else said.push(w.saved_ms > 0 ? `${across}, Stoop's overhead used all ${duration(w.saved_ms)} saved by stooped checks.` : `${across}, no checks saved time.`);
    }
    if (w.skipped_unknown > 0) said.push(`${many(w.skipped_unknown, "stooped check")} had no recorded time and ${w.skipped_unknown === 1 ? "counts" : "count"} as no saving.`);
    if (w.planned === undefined) {
      said.push("Prelaunch savings are unavailable and are not included.");
    } else {
      said.push(`Includes ${duration(w.planned.saved_ms)} of prelaunch savings from published reports${w.planned.from > w.from ? `, available from ${date(w.planned.from)}` : ""}.`);
    }
    return el("div", { class: "net" },
      figure,
      el("p", { class: "of" }, net > 0 ? `net CI time saved ${OVER[name]}` : OVER[name]),
      el("p", { class: "why" }, `${said.join(" ")} `, el("span", { class: "nobr" }, `${span(w)}.`)));
  }

  // What that net time comes to, each figure worked from the one before it. Results take two
  // significant figures after "about", as in the run reports, and one too small to show reads as
  // under the least shown, never as zero. The working beside each shows a digit or two more. With
  // no net saving there is nothing to convert, so nothing is estimated.
  function estimates(net) {
    if (net <= 0) return el("p", { class: "sum none" }, "No electricity, emissions or driving estimate: this period has no net saving to convert.");
    const hours = net / 3_600_000;
    const kwh = (hours * RUNNER_W) / 1000;
    const grams = kwh * GRID_G;
    const miles = grams / CAR_G;
    const about = (v, least, unit) => (v < least ? ["under", `${least}${THIN}${unit}`] : ["about", `${figures(v, 2)}${THIN}${unit}`]);
    const kilos = (digits) => Number(grams.toPrecision(digits)) >= 1000;
    const co2 = () => ["CO", el("sub", null, "2")];
    const row = (label, [word, ...figure], ...how) => el("div", null,
      el("dt", null, label),
      el("dd", null, el("span", { class: "res" }, el("i", null, word), " ", ...figure), el("span", { class: "how" }, ...how)));
    return el("div", { class: "sum" },
      el("p", { class: "est" }, "Estimated from that time, not metered"),
      el("dl", null,
        row("Electricity", about(kwh, 0.0001, "kWh"),
          `${hours < 1000 ? figures(hours, 4) : count.format(Math.floor(hours))} h × ${RUNNER_W} W ÷ 1,000`),
        row("Emissions avoided", [...(kilos(2) ? about(grams / 1000, 0, "kg") : about(grams, 0.01, "g")), " ", ...co2(), "e"],
          `${figures(kwh, 3)} kWh × ${GRID_G} g `, ...co2(), "e per kWh"),
        row("Same as driving a typical car", about(miles, 0.01, figures(miles, 2) === "1" ? "mile" : "miles"),
          `${kilos(3) ? `${figures(grams / 1000, 3)} kg` : `${figures(grams, 3)} g`} ÷ EPA's ${CAR_G} g `, ...co2(), " a mile")));
  }

  // Full against Ran, from the jobs that reported both: the share of Full that never ran, then one
  // line as long as Full, with Ran from its start and Saved from its end. The block's data-compare
  // names what it shows. Without such jobs, or with no command work in them, it says why, and no
  // other figure stands in for the share.
  function compare(w) {
    const k = w.work;
    const unmeasured = (kind, text) => ({ kind, parts: [el("p", { class: "live-state unmeasured" }, text)] });
    if (k === undefined) return unmeasured("missing", "Full and Ran timings are not available for this period.");
    const covered = `${count.format(k.jobs)} of ${many(w.jobs, "job")}`;
    if (k.jobs === 0) return unmeasured("none", `Full and Ran timings are not available for this period: ${covered} had complete timings.`);
    if (k.baseline_ms === 0) return unmeasured("zero", `There is no command work to compare for this period: the ${covered} with complete timings recorded none.`);
    const x = share(k);
    const saved = k.baseline_ms - k.work_ms;
    const ranShown = k.baseline_ms >= 60_000 && saved >= 60_000 && k.work_ms >= 60_000
      ? (Math.floor(k.baseline_ms / 60_000) - Math.floor(saved / 60_000)) * 60_000 : k.work_ms;
    const fill = (name, parts, ms) => el("span", { class: `fill ${name}`, style: `width:${width(parts, ms)}` });
    const row = (name, label, ms) => el("div", { class: name }, el("dt", null, label), el("dd", null, duration(ms)));
    return {
      kind: "ready",
      parts: [
        el("p", { class: "rate" }, tenths(x), el("span", { class: "pct" }, "%")),
        el("p", { class: "rate-of" }, `of command work never ran, in the ${covered} with complete timings. Stoop's own time is on neither side.`),
        el("div", { class: "pair", style: `--saved:${width(Number(x), saved)}` },
          el("dl", null, row("full", "Full", k.baseline_ms), row("ran", "Ran", ranShown), row("saved", "Saved", saved)),
          el("div", { class: "track", "aria-hidden": "true" }, fill("ran", Number(1000n - x), k.work_ms), fill("saved", Number(x), saved))),
      ],
    };
  }

  // One period: the net time saved and what it comes to, the measured work, then the counts.
  function view(name, w) {
    if (w.jobs === 0 && w.planned === undefined) {
      return el("div", { class: "view", "data-period": name },
        state(`No job reports counted for ${span(w)}. Prelaunch savings are unavailable.`));
    }
    if (quiet(w)) {
      return el("div", { class: "view", "data-period": name },
        state(name === "last_30_days" ? `No jobs counted in the last 30 days, ${span(w)}.` : `No jobs counted since launch, ${span(w)}.`),
        w.planned.from > w.from ? el("p", { class: "note" }, `Prelaunch savings are available from ${date(w.planned.from)}.`) : null);
    }
    const row = (label, value, why) => el("div", null, el("dt", null, label), el("dd", null, value), el("dd", { class: "why" }, why));
    const ledger = el("dl", { class: "ledger" },
      row("Checks", count.format(w.checks), `${count.format(w.skipped)} stooped and ${count.format(w.checks - w.skipped)} ran in reported jobs.`),
      name === "last_30_days" ? row("Repositories", count.format(w.projects), "That submitted job reports during these days, including their first day.") : null,
      row("Inputs checked", count.format(w.inputs_checked), "Stoop checks recorded inputs before reusing a result."),
      row("Longest unchanged", duration(w.longest_unchanged_s * 1000), "The age of the oldest result Stoop reused."));
    const { kind, parts } = compare(w);
    return el("div", { class: "view", "data-period": name },
      headline(name, w), estimates(w.net_saved_ms), el("div", { class: "work", "data-compare": kind }, ...parts), ledger);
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

  // Keep the period controls in place across refreshes, including keyboard focus. When the numbers
  // were counted, or that they are stale, stands beside the controls, before any of them.
  function ready(region, body, selected, choose, stale = false) {
    let controls = region.querySelector(".periods");
    if (!controls) {
      const buttons = Object.keys(LABEL).map((name) => el("button", { type: "button", "data-period": name }, LABEL[name]));
      controls = el("div", { class: "periods", role: "group", "aria-label": "Period" }, ...buttons);
      for (const button of buttons) button.addEventListener("click", () => choose(button.dataset.period));
      region.replaceChildren(controls);
    }
    for (const node of [...region.children]) if (node !== controls) node.remove();
    region.append(stale ? staleSince(body) : asOf(body));
    for (const name of Object.keys(LABEL)) {
      const current = view(name, body[name]);
      if (name === "since_launch") current.prepend(...[gaps(body.since_launch)].filter(Boolean));
      current.hidden = name !== selected;
      region.append(current);
    }
    for (const button of controls.children) button.setAttribute("aria-pressed", String(button.dataset.period === selected));
  }

  // The line under the hero names the 30-day skips, only once they have been read.
  function tick(body) {
    const line = document.querySelector('[data-live="tick"]');
    const w = body.last_30_days;
    if (!line) return;
    if (w.jobs === 0) {
      line.hidden = true;
      line.replaceChildren();
      return;
    }
    if (!line.querySelector("b")) {
      line.replaceChildren(el("b"), document.createTextNode(""), el("a", { href: "#totals" }, "See the totals"));
    }
    line.firstChild.textContent = `${count.format(w.skipped)} of ${many(w.checks, "check")}`;
    line.childNodes[1].textContent = ` stooped across ${many(w.jobs, "reported job")} in the last 30 days. `;
    line.hidden = false;
  }

  function totals(region) {
    const origin = region.dataset.totals;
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
        if (!fits((value) => totalsShape(value, origin === "https://reports.stoop.build"), body)) {
          answer.state = "unreadable";
        } else {
          const stamp = Date.parse(body.as_of);
          // A cached observation is valid while its timestamp remains fresh.
          if (stamp < started - 60_000 || stamp > Date.now() + 60_000 || stamp < lastStamp) {
            answer.state = "stale";
          } else {
            lastStamp = stamp;
          }
        }
      }
      if (answer.state === "ok") {
        if (quiet(body.last_30_days) && quiet(body.since_launch)
            && body.last_30_days.planned.from === body.last_30_days.from
            && body.since_launch.planned.from === body.since_launch.from) {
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
          ready(region, lastGood, selected, choose, true);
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

  // Stoop's own README badge, with the report it opens. The image loads without credentials once the
  // reader comes near it. The caption beside it links the same report, so nothing is lost without it.
  function badge(slot, origin) {
    const says = (text) => slot.replaceChildren(text);
    if (!origin) { says("This copy of the site asks the collector for nothing, so it shows no badge."); return; }
    const image = el("img", { alt: slot.dataset.alt, height: "20", loading: "lazy", crossorigin: "anonymous" });
    image.addEventListener("error", () => says("The badge could not be loaded."), { once: true });
    image.src = origin + slot.dataset.badge;
    slot.replaceChildren(el("a", { href: slot.dataset.report }, image));
  }

  function init() {
    const region = document.querySelector('[data-live="totals"]');
    if (!region) return;
    totals(region);
    const slot = document.querySelector('[data-live="badge"]');
    if (slot) badge(slot, region.dataset.collector);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
