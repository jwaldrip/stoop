// The live totals on the home page, in an isolated headless Chrome on the built site.
//
// The tests run on the published build, which reads https://metrics.stoop.build. Requests to the
// collector never leave the browser: the DevTools Fetch domain answers them from
// test/fixtures/collector. totals-populated, -empty and -incomplete are responses the collector's
// own code produced (collector/internal/totals, from reports accepted through its ingest path,
// with the clock at 2026-12-03T18:20:05Z) before it summed timings, so they carry no timed group.
// The totals-timed files were written by hand to the timed group's contract: the jobs whose
// reports carried a baseline, their checks, saved and overhead time, and that baseline, each
// within its period's own sums. Every answer carries the collector's CORS header, so the page
// reads them as it would read the real collector. Expected text is written out by hand, so a
// formatting change shows up here. One test builds the offline copy, which names no collector. The Pages
// workflow uploads whatever the site tests leave in _site, so the hooks build the published site
// before and after the tests, and the last hook checks that it names the collector.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { SITE, SITE_DIR } from "./support/build.mjs";
import { findChrome, launchChrome, newTarget, serveSite } from "./support/chrome.mjs";

const COLLECTOR = "https://metrics.stoop.build";
const FIXTURES = join(SITE, "test", "fixtures", "collector");
const fixture = (name) => readFileSync(join(FIXTURES, name), "utf8");
const T = "\u2009";

// Builds the site with STOOP_SITE_COLLECTOR set to `collector`, or unset when it is undefined,
// whatever this process's environment holds.
const build = (collector) => {
  const env = { ...process.env };
  delete env.STOOP_SITE_COLLECTOR;
  if (collector !== undefined) env.STOOP_SITE_COLLECTOR = collector;
  const result = spawnSync(process.execPath, [join(SITE, "build.mjs")], { encoding: "utf8", env });
  if (result.status !== 0) throw new Error(`site/build.mjs failed:\n${result.stdout}${result.stderr}`);
  return readFileSync(join(SITE_DIR, "index.html"), "utf8");
};
// What the Pages workflow builds and uploads: no STOOP_SITE_COLLECTOR at all.
const PUBLISHED = undefined;
const OFFLINE = "";

const json = (body, status = 200) => ({ status, headers: { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "no-store" }, body });
const bare = (status) => ({ status, headers: { "access-control-allow-origin": "*" }, body: "" });
const totalsAnswer = (reply) => (request) => (request.url === `${COLLECTOR}/v1/totals` ? reply : null);
// Leaves the totals request pending, so the page stays in its loading state.
const held = (request) => (request.url === `${COLLECTOR}/v1/totals` ? undefined : null);

let chrome;
let site;
before(async () => {
  build(PUBLISHED);
  chrome = await launchChrome(findChrome());
  site = await serveSite(SITE_DIR);
});
after(async () => {
  await site?.close();
  await chrome?.close();
  assert.match(build(PUBLISHED), / data-collector="https:\/\/metrics\.stoop\.build"/, "the tests leave the published build in _site for the Pages workflow");
});

// Opens the home page with the collector answered by `answer`, and waits for the totals to settle
// unless `settle` is false.
async function openHome(answer, { scripts = true, settle = true, clock = false } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  // The fixtures share one UTC timestamp. Keep the page clock ticking relative to it.
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
    const start = Date.parse("2026-12-03T18:20:05Z");
    Date.now = () => start + Math.floor(performance.now());
  })()` });
  if (clock) await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
    const set = window.setTimeout, clear = window.clearTimeout;
    let next = 1000000, timers = new Map(), hidden = false;
    window.setTimeout = (fn, ms, ...args) => {
      if (ms !== 15000 && ms !== 8000) return set(fn, ms, ...args);
      const id = next++; timers.set(id, { ms, fn: () => fn(...args) }); return id;
    };
    window.clearTimeout = (id) => { if (timers.has(id)) timers.delete(id); else clear(id); };
    const fire = (ms) => {
      const matching = [...timers.entries()].filter(([, timer]) => timer.ms === ms);
      matching.forEach(([id, timer]) => { timers.delete(id); timer.fn(); });
      return matching.length;
    };
    window.testRefresh = () => fire(15000);
    window.testTimeout = () => fire(8000);
    window.testTimers = (ms) => [...timers.values()].filter((timer) => timer.ms === ms).length;
    const fetch = window.fetch.bind(window);
    window.testRequests = [];
    window.fetch = (url, options) => {
      window.testRequests.push({ url, credentials: options.credentials, cache: options.cache, signal: Boolean(options.signal) });
      return fetch(url, options);
    };
    window.testVisibility = (value) => { hidden = value; document.dispatchEvent(new Event("visibilitychange")); };
    Object.defineProperty(document, "hidden", { get: () => hidden });
  })()` });
  if (!scripts) await cdp.send("Emulation.setScriptExecutionDisabled", { value: true });
  const problems = cdp.trackProblems();
  const requests = await cdp.intercept(`${COLLECTOR}/*`, answer);
  const loaded = cdp.nextEvent("Page.loadEventFired");
  await cdp.send("Page.navigate", { url: `${site.origin}/index.html` });
  await loaded;
  const state = scripts && settle ? await settled(cdp, '[data-live="totals"]', ["loading"]) : null;
  return { cdp, problems, requests, state };
}

// Resolves with the element's data-state once it is set and no longer one of `pending`.
const settled = (cdp, selector, pending) => cdp.evaluate(`new Promise((resolve, reject) => {
  const started = Date.now();
  (function poll() {
    const state = document.querySelector(${JSON.stringify(selector)}).dataset.state;
    if (state && !${JSON.stringify(pending)}.includes(state)) resolve(state);
    else if (Date.now() - started > 10000) reject(new Error("still " + state));
    else setTimeout(poll, 20);
  })();
})`);

// The visible text of an element, one line per block.
const textOf = (cdp, selector) => cdp.evaluate(`document.querySelector(${JSON.stringify(selector)}).innerText.replace(/\\n+/g, "\\n").trim()`);
// What one period shows: the share of command time and what it is of, the time bar as each
// segment's class and width, the bar's key, why no share is shown, the counts of checks, and the
// ledger rows as [label, value, why].
const period = (cdp, name) => cdp.evaluate(`(() => {
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  if (!view) return null;
  const bar = view.querySelector(".split");
  return {
    hidden: view.hidden,
    rate: view.querySelector(".rate")?.textContent ?? null,
    of: view.querySelector(".rate-of")?.textContent ?? null,
    bar: bar ? [...bar.children].map((part) => part.className + " " + part.style.width) : null,
    key: view.querySelector(".split-key") ? [...view.querySelectorAll(".split-key > span")].map((part) => part.textContent) : null,
    untimed: view.querySelector(".untimed")?.textContent ?? null,
    counts: view.querySelector(".counts")?.textContent ?? null,
    rows: [...view.querySelectorAll(".ledger > div")].map((row) => [row.querySelector("dt").textContent, row.querySelector("dd").textContent, row.querySelector(".why")?.textContent ?? ""]),
    note: view.querySelector(".note")?.textContent ?? null,
    state: view.querySelector(":scope > .live-state")?.textContent ?? null,
  };
})()`);
const numbersShown = (cdp) => cdp.evaluate(`Boolean(document.querySelector('[data-live="totals"] .view, [data-live="totals"] .ledger'))`);

test("while the totals are being read the region says so and is busy", async () => {
  const { cdp, problems, requests } = await openHome(held, { settle: false });
  assert.equal(await settled(cdp, '[data-live="totals"]', []), "loading");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "Reading the totals from the collector.");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"]').getAttribute("aria-busy")`), "true");
  assert.equal(requests.length, 1);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the published build names https://metrics.stoop.build as its only collector", () => {
  const html = readFileSync(join(SITE_DIR, "index.html"), "utf8");
  assert.deepEqual(html.match(/data-collector="[^"]*"/g), [`data-collector="${COLLECTOR}"`]);
  assert.match(html, /<div class="board" data-live="totals" data-collector="https:\/\/metrics\.stoop\.build">/);
});

test("the section says which jobs count and that they are self-reported, and offers no badge to embed", async () => {
  const { cdp, problems } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  const intro = await textOf(cdp, "#totals .head");
  assert.match(intro, /participating GitHub Actions workflows/);
  assert.match(intro, /Every accepted job counts, including a repository's first day/);
  assert.match(intro, /Runner setup and checkout are excluded/);
  assert.match(intro, /GitHub verifies the sender, not the measurements/);
  assert.match(await textOf(cdp, "#totals .facts"), /STOOP_REPORT=off or DO_NOT_TRACK=1 stops reporting when set on the job and its reporter\./);
  const badges = await textOf(cdp, "#totals .badges");
  assert.match(badges, /A badge shows one repository's net time saved over the last 30 UTC days, its first day included\./);
  assert.match(badges, /A repository's CI can claim its unlisted address unless the repository or owner is denied\./);
  assert.match(await textOf(cdp, "#totals .badges figcaption"), /not any project's numbers/);
  assert.equal(await cdp.evaluate(`document.querySelectorAll("main form, main input").length`), 0);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the totals use a plain GET on load, and every number shown comes from the response", async () => {
  const { cdp, problems, requests, state } = await openHome(totalsAnswer(json(fixture("totals-timed.json"))));
  assert.equal(state, "ready");
  assert.equal(requests.length, 1, "one initial request");
  const [request] = requests;
  assert.equal(request.method, "GET");
  assert.equal(request.url, `${COLLECTOR}/v1/totals`, "no query string, so nothing busts the cache");
  const names = Object.keys(request.headers).map((name) => name.toLowerCase());
  for (const name of ["authorization", "cookie", "content-type"]) assert.ok(!names.includes(name), `no ${name} header`);
  assert.deepEqual(names.filter((name) => name.startsWith("x-")), [], "no custom headers");
  // Net saved over the timed jobs' baseline: 31.2951% shows as 31.2, never rounded up. Skips are
  // 74.8% of the checks, a share the page no longer draws.
  assert.deepEqual(await period(cdp, "last_30_days"), {
    hidden: false,
    rate: "31.2%",
    of: "of estimated command time saved, after overhead. Based on 1,031 of 1,248 jobs with complete timings.",
    bar: ["s 31.2%", "r 68.8%"],
    key: [`217${T}h saved`, `478${T}h spent`],
    untimed: null,
    counts: "9,862 checks in 1,248 jobs: 7,377 skipped and 2,485 ran, 4 Nov 2026 to 3 Dec 2026, UTC.",
    rows: [
      ["Net time saved (all jobs)", `281${T}h`, `287${T}h saved by skips, less 6.0${T}h of stoop's own time. Skips with no recorded duration count as no saving: 214 of them.`],
      ["Repositories", "7", "That reported during these days, including their first day."],
      ["Inputs checked", "2,391,550", "A skip compares its recorded inputs before the command runs."],
      ["Largest single skip", `25${T}min`, "The most time one skipped command saved."],
      ["Longest unchanged", `66.0${T}h`, "The age of the oldest proof a skip used."],
    ],
    note: null,
    state: null,
  });
  assert.deepEqual(await period(cdp, "since_launch"), {
    hidden: true,
    rate: "27.7%",
    of: "of estimated command time saved, after overhead. Based on 1,520 of 3,904 jobs with complete timings.",
    bar: ["s 27.7%", "r 72.3%"],
    key: [`299${T}h saved`, `778${T}h spent`],
    untimed: null,
    counts: "30,417 checks in 3,904 jobs: 22,105 skipped and 8,312 ran, 1 Sep 2026 to 3 Dec 2026, UTC.",
    rows: [
      ["Net time saved (all jobs)", `803${T}h`, `821${T}h saved by skips, less 18.4${T}h of stoop's own time. Skips with no recorded duration count as no saving: 1,830 of them.`],
      ["Inputs checked", "7,114,902", "A skip compares its recorded inputs before the command runs."],
      ["Largest single skip", `25${T}min`, "The most time one skipped command saved."],
      ["Longest unchanged", `144${T}h`, "The age of the oldest proof a skip used."],
    ],
    note: null,
    state: null,
  });
  const text = await textOf(cdp, '[data-live="totals"]');
  assert.ok(text.endsWith("As of 3 Dec 2026, 18:20:05 UTC."), text);
  assert.doesNotMatch(text, /incomplete/);
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks skipped across 1,248 jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the period buttons switch views without reading again", async () => {
  const { cdp, problems, requests } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  await cdp.evaluate(`document.querySelector('[data-live="totals"] button[data-period="since_launch"]').click()`);
  assert.equal((await period(cdp, "since_launch")).hidden, false);
  assert.equal((await period(cdp, "last_30_days")).hidden, true);
  assert.equal(await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').getAttribute("aria-pressed")`), "true");
  assert.equal(requests.length, 1);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a collector with nothing counted says so, with no numbers", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-empty.json"))));
  assert.equal(state, "empty");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "No reports counted yet.\nAs of 3 Dec 2026, 18:20:05 UTC.");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("since-launch totals with gaps are marked incomplete, with the day from which they hold", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-incomplete.json"))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.equal(last.state, "No jobs counted in the last 30 days, 4 Nov 2026 to 3 Dec 2026, UTC.");
  assert.deepEqual(last.rows, []);
  const since = await period(cdp, "since_launch");
  assert.equal(since.rate, null, "no timings, so no share");
  assert.equal(since.untimed, "No command-time baseline is available for this period.");
  assert.equal(since.counts, "60 checks in 10 jobs: 40 skipped and 20 ran, 1 Sep 2026 to 3 Dec 2026, UTC.");
  assert.deepEqual(since.rows[0], ["Net time saved (all jobs)", `1.0${T}h`, `1.0${T}h saved by skips, less 2${T}min of stoop's own time.`]);
  assert.equal(since.note, "The since-launch totals are incomplete: 3 days could not be verified, and 56 days are still being recovered. Days from 30 Oct 2026 on are complete.");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true, "no 30-day claim when the 30 days are quiet");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("small and negative numbers keep their units and signs, and developer counters stay hidden", async () => {
  // The populated response with the 30-day counters changed to cover the remaining formats. The
  // developer counters are the ones the collector's read contract test produces; developer
  // machines do not report, so the page shows none of them.
  const body = JSON.parse(fixture("totals-populated.json"));
  Object.assign(body.last_30_days, { saved_ms: 45_000, overhead_ms: 125_000, net_saved_ms: -80_000, skipped_unknown: 2 });
  body.last_30_days.developer = { checks: 3, skipped: 2, skipped_unknown: 0, saved_ms: 90_000, overhead_ms: 10_000, net_saved_ms: 80_000, largest_saved_ms: 90_000, longest_unchanged_s: 17, inputs_checked: 7 };
  const { cdp, problems, state } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.deepEqual(last.rows[0], ["Net time saved (all jobs)", `\u22121${T}min`, `45${T}s saved by skips, less 2${T}min of stoop's own time. Skips with no recorded duration count as no saving: 2 of them.`]);
  assert.doesNotMatch(await textOf(cdp, '[data-live="totals"]'), /developer/i);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("subsecond skips and overhead keep their milliseconds instead of reading as zero", async () => {
  const body = JSON.parse(fixture("totals-populated.json"));
  Object.assign(body.last_30_days, { saved_ms: 554, overhead_ms: 555, net_saved_ms: -1, largest_saved_ms: 186 });
  Object.assign(body.since_launch, { saved_ms: 1000, overhead_ms: 999, net_saved_ms: 1, largest_saved_ms: 446 });
  const { cdp, problems } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  const last = await period(cdp, "last_30_days");
  assert.deepEqual(last.rows[0], ["Net time saved (all jobs)", `\u22121${T}ms`, `554${T}ms saved by skips, less 555${T}ms of stoop's own time.`]);
  assert.equal(last.rows.find(([label]) => label === "Largest single skip")[1], `186${T}ms`);
  const since = await period(cdp, "since_launch");
  assert.deepEqual(since.rows[0], ["Net time saved (all jobs)", `1${T}ms`, `1${T}s saved by skips, less 999${T}ms of stoop's own time.`]);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("an older collector's totals keep their counts and hours, and show no share of command time", async () => {
  // These totals predate timings. Their 74.8% of checks skipped must not stand in for a share of
  // time, so neither period shows a percentage or a bar.
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  assert.equal(state, "ready");
  assert.deepEqual(await period(cdp, "last_30_days"), {
    hidden: false,
    rate: null,
    of: null,
    bar: null,
    key: null,
    untimed: "No command-time baseline is available for this period.",
    counts: "7,419 checks in 933 jobs: 5,553 skipped and 1,866 ran, 4 Nov 2026 to 3 Dec 2026, UTC.",
    rows: [
      ["Net time saved (all jobs)", `219${T}h`, `224${T}h saved by skips, less 4.3${T}h of stoop's own time.`],
      ["Repositories", "5", "That reported during these days, including their first day."],
      ["Inputs checked", "1,763,820", "A skip compares its recorded inputs before the command runs."],
      ["Largest single skip", `3${T}min`, "The most time one skipped command saved."],
      ["Longest unchanged", `22.0${T}h`, "The age of the oldest proof a skip used."],
    ],
    note: null,
    state: null,
  });
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.rate, since.bar, since.key], [null, null, null]);
  assert.equal(since.untimed, "No command-time baseline is available for this period.");
  assert.equal(since.counts, "7,419 checks in 933 jobs: 5,553 skipped and 1,866 ran, 12 Nov 2026 to 3 Dec 2026, UTC.");
  assert.equal(since.rows.length, 4, "no repository count for since launch");
  assert.doesNotMatch(await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`), /%/, "no percentage in either period");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "5,553 of 7,419 checks skipped across 933 jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a negative net shows a negative share and extra time, never a saving", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-timed-negative.json"))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.equal(last.rate, "\u22123.3%", "-3.2247% rounds toward negative infinity, so the cost is never understated");
  assert.equal(last.of, "of estimated command time saved, after overhead. Overhead exceeded the time skips saved. Based on 41 of 58 jobs with complete timings.");
  assert.deepEqual(last.bar, ["s 0%", "r 100%"], "nothing saved, so the whole bar is time spent");
  assert.deepEqual(last.key, [`14${T}min extra`, `7.4${T}h spent`]);
  assert.equal(last.counts, "214 checks in 58 jobs: 96 skipped and 118 ran, 4 Nov 2026 to 3 Dec 2026, UTC.");
  assert.deepEqual(last.rows[0], ["Net time saved (all jobs)", `\u221214${T}min`, `19${T}min saved by skips, less 34${T}min of stoop's own time.`]);
  // The same response's since-launch period is positive, and is read on its own.
  const since = await period(cdp, "since_launch");
  assert.equal(since.rate, "11.1%");
  assert.equal(since.of, "of estimated command time saved, after overhead. Based on 187 of 402 jobs with complete timings.");
  assert.deepEqual(since.bar, ["s 11.1%", "r 88.9%"]);
  assert.deepEqual(since.key, [`9.2${T}h saved`, `73.3${T}h spent`]);
  assert.deepEqual(since.rows[0], ["Net time saved (all jobs)", `15.2${T}h`, `18.0${T}h saved by skips, less 2.7${T}h of stoop's own time. Skips with no recorded duration count as no saving: 85 of them.`]);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("with no timed jobs, or no command time in them, a period keeps its counts and hours but shows no share", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-timed-zero.json"))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.deepEqual([last.rate, last.of, last.bar, last.key], [null, null, null, null]);
  assert.equal(last.untimed, "No command-time baseline is available for this period: 0 of 1,248 jobs had complete timings.");
  assert.equal(last.counts, "9,862 checks in 1,248 jobs: 7,377 skipped and 2,485 ran, 4 Nov 2026 to 3 Dec 2026, UTC.");
  assert.deepEqual(last.rows[0], ["Net time saved (all jobs)", `281${T}h`, `287${T}h saved by skips, less 6.0${T}h of stoop's own time. Skips with no recorded duration count as no saving: 214 of them.`]);
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.rate, since.of, since.bar, since.key], [null, null, null, null]);
  assert.equal(since.untimed, "No command-time baseline is available for this period: the 2 of 3,904 jobs with complete timings recorded no command time.");
  assert.equal(since.rows[0][1], `803${T}h`);
  assert.doesNotMatch(await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`), /%/, "no percentage in either period");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks skipped across 1,248 jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();

  // A period without a timing group is read on its own: the other keeps its share.
  const mixed = JSON.parse(fixture("totals-timed.json"));
  delete mixed.since_launch.timed;
  const second = await openHome(totalsAnswer(json(JSON.stringify(mixed))));
  assert.equal(second.state, "ready");
  assert.equal((await period(second.cdp, "last_30_days")).rate, "31.2%");
  assert.equal((await period(second.cdp, "since_launch")).untimed, "No command-time baseline is available for this period.");
  assert.deepEqual(second.problems, []);
  second.cdp.close();
});

// Whether a period's headline stays inside its column, measured on its rendered text.
const headlineFits = (cdp, name) => cdp.evaluate(`document.fonts.ready.then(() => {
  document.querySelector('button[data-period="${name}"]').click();
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  const range = document.createRange();
  range.selectNodeContents(view.querySelector(".rate"));
  const text = range.getBoundingClientRect(), column = view.querySelector(".lead").getBoundingClientRect();
  return text.width > 0 && text.left >= column.left - 0.5 && text.right <= column.right + 0.5;
})`);

test("the share is exact and rounds down, and a long one still fits its column", async () => {
  const answer = (change) => {
    const body = JSON.parse(fixture("totals-timed.json"));
    change(body);
    return totalsAnswer(json(JSON.stringify(body)));
  };
  const shown = async (cdp, name) => {
    const p = await period(cdp, name);
    return [p.rate, p.bar, p.key];
  };

  // Over 30 days the overhead equals what skips saved. Since launch, 1000 times net over baseline
  // is 111 less 1/baseline: floating point rounds that up to 111, and the page must show 11.0.
  let { cdp, problems } = await openHome(answer((b) => {
    Object.assign(b.last_30_days.timed, { saved_ms: 18_940_200, net_saved_ms: 0 });
    Object.assign(b.since_launch, { saved_ms: 999_802_074_618_250, net_saved_ms: 999_802_008_333_350 });
    Object.assign(b.since_launch.timed, { saved_ms: 999_799_117_276_250, overhead_ms: 0, net_saved_ms: 999_799_117_276_250, baseline_ms: 9_007_199_254_740_991 });
  }));
  assert.deepEqual(await shown(cdp, "last_30_days"), ["0.0%", ["s 0%", "r 100%"], [`0${T}s saved`, `696${T}h spent`]]);
  assert.deepEqual((await shown(cdp, "since_launch")).slice(0, 2), ["11.0%", ["s 11%", "r 89%"]]);
  assert.deepEqual(problems, []);
  cdp.close();

  // Everything saved with no overhead, and a loss of one millisecond, which still shows as a loss.
  ({ cdp, problems } = await openHome(answer((b) => {
    Object.assign(b.last_30_days.timed, { overhead_ms: 0, net_saved_ms: 803_227_000, baseline_ms: 803_227_000 });
    Object.assign(b.since_launch.timed, { saved_ms: 1_000_000, overhead_ms: 1_000_001, net_saved_ms: -1, baseline_ms: 1_000_000 });
  })));
  assert.deepEqual(await shown(cdp, "last_30_days"), ["100.0%", ["s 100%", "r 0%"], [`223${T}h saved`, `0${T}s spent`]]);
  assert.deepEqual(await shown(cdp, "since_launch"), ["\u22120.1%", ["s 0%", "r 100%"], [`1${T}ms extra`, `16${T}min spent`]]);
  assert.deepEqual(problems, []);
  cdp.close();

  // Losses larger than the baseline itself are not clamped, and still fit beside the ledger.
  ({ cdp, problems } = await openHome(answer((b) => {
    Object.assign(b.last_30_days.timed, { saved_ms: 600_000, overhead_ms: 1_442_300, net_saved_ms: -842_300, baseline_ms: 682_500 });
    Object.assign(b.since_launch.timed, { saved_ms: 60_000, overhead_ms: 902_300, net_saved_ms: -842_300, baseline_ms: 68_231 });
  })));
  assert.equal((await period(cdp, "last_30_days")).rate, "\u2212123.5%");
  assert.equal((await period(cdp, "since_launch")).rate, "\u22121,234.5%");
  for (const metrics of [{ width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }, { width: 390, height: 844, deviceScaleFactor: 2, mobile: true }]) {
    await cdp.send("Emulation.setDeviceMetricsOverride", metrics);
    for (const name of ["last_30_days", "since_launch"]) assert.equal(await headlineFits(cdp, name), true, `${name} at ${metrics.width}px`);
  }
  // The measurement can fail: at full size the longest number runs past its column.
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await cdp.evaluate(`document.querySelector('.view[data-period="since_launch"] .rate').style.setProperty("--fit", "1")`);
  assert.equal(await headlineFits(cdp, "since_launch"), false);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a timing group that does not fit its period makes the whole answer unreadable", async () => {
  const unreadable = "The collector's answer could not be read, so the totals cannot be shown.";
  const cases = [
    ["a null group", (b) => { b.last_30_days.timed = null; }],
    ["a fractional count", (b) => { b.since_launch.timed.jobs = 1.5; }],
    ["a negative baseline", (b) => { b.last_30_days.timed.baseline_ms = -1; }],
    ["a baseline written as text", (b) => { b.last_30_days.timed.baseline_ms = "2506100000"; }],
    ["an unsafe baseline", (b) => { b.since_launch.timed.baseline_ms = 2 ** 53; }],
    ["a net that is not saved less overhead", (b) => { b.last_30_days.timed.net_saved_ms += 1; }],
    ["more timed jobs than jobs", (b) => { b.last_30_days.timed.jobs = b.last_30_days.jobs + 1; }],
    ["more timed checks than checks", (b) => { b.since_launch.timed.checks = b.since_launch.checks + 1; }],
    ["more timed jobs than timed checks", (b) => { Object.assign(b.last_30_days.timed, { jobs: 2, checks: 1 }); }],
    ["more timed saving than the period saved", (b) => {
      const t = b.last_30_days.timed;
      Object.assign(t, { saved_ms: b.last_30_days.saved_ms + 1, baseline_ms: b.last_30_days.saved_ms + 1 });
      t.net_saved_ms = t.saved_ms - t.overhead_ms;
    }],
    ["more timed overhead than the period's", (b) => {
      const t = b.last_30_days.timed;
      t.overhead_ms = b.last_30_days.overhead_ms + 1;
      t.net_saved_ms = t.saved_ms - t.overhead_ms;
    }],
    ["a saving larger than its baseline", (b) => { b.since_launch.timed.baseline_ms = b.since_launch.timed.saved_ms - 1; }],
    ["no timed jobs but a baseline", (b) => { b.last_30_days.timed = { jobs: 0, checks: 0, saved_ms: 0, overhead_ms: 0, net_saved_ms: 0, baseline_ms: 1 }; }],
    ["no timed jobs but a check", (b) => { b.last_30_days.timed = { jobs: 0, checks: 1, saved_ms: 0, overhead_ms: 0, net_saved_ms: 0, baseline_ms: 0 }; }],
  ];
  for (const [name, change] of cases) {
    const body = JSON.parse(fixture("totals-timed.json"));
    change(body);
    const { cdp, problems, state } = await openHome(totalsAnswer(json(JSON.stringify(body))));
    assert.equal(state, "unavailable", name);
    assert.equal(await textOf(cdp, '[data-live="totals"]'), unreadable, name);
    assert.equal(await numbersShown(cdp), false, name);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true, name);
    assert.deepEqual(problems, [], name);
    cdp.close();
  }
});


test("a paused, failing or unreachable collector, or an answer of the wrong shape, shows no numbers", async () => {
  const populated = fixture("totals-populated.json");
  const altered = (change) => {
    const body = JSON.parse(populated);
    change(body);
    return json(JSON.stringify(body));
  };
  const unreadable = "The collector's answer could not be read, so the totals cannot be shown.";
  const stale = "Current totals are unavailable. This page will try again.";
  const legacy = json(populated);
  legacy.headers["cache-control"] = "public, max-age=600";
  const cases = [
    ["unavailable", legacy, stale],
    ["unavailable", altered((b) => { b.as_of = "2026-12-03T18:18:05Z"; }), stale],
    ["unavailable", altered((b) => { b.as_of = "2026-12-03T18:22:05Z"; }), stale],
    ["paused", bare(410), "Reading is paused on the collector, so the totals cannot be shown."],
    ["unavailable", bare(429), "The collector is busy, so the totals cannot be shown."],
    ["unavailable", bare(503), "The collector answered HTTP 503, so the totals cannot be shown."],
    ["unavailable", null, "The collector could not be reached, so the totals cannot be shown."],
    ["unavailable", { status: 200, headers: { "content-type": "application/json" }, body: populated }, "The collector could not be reached, so the totals cannot be shown."],
    ["unavailable", json("{"), unreadable],
    ["unavailable", altered((b) => { b.v = 2; }), unreadable],
    ["unavailable", altered((b) => { b.last_30_days.jobs = -1; }), unreadable],
    // Out-of-range dates: a month that does not exist, a day past the end of its month, and an as-of stamp that is not a time.
    ["unavailable", altered((b) => { b.last_30_days.from = "2026-13-01"; }), unreadable],
    ["unavailable", altered((b) => { b.since_launch.complete_from = "2026-02-30"; }), unreadable],
    ["unavailable", altered((b) => { b.as_of = "2026-13-03T18:20:05Z"; }), unreadable],
  ];
  for (const [expected, reply, message] of cases) {
    const { cdp, problems, state } = await openHome(totalsAnswer(reply));
    assert.equal(state, expected, message);
    assert.equal(await textOf(cdp, '[data-live="totals"]'), message);
    assert.equal(await numbersShown(cdp), false);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"]').hasAttribute("aria-busy")`), false, "the region is no longer busy");
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// Wait for DevTools interception and DOM updates without relying on the refresh interval.
async function until(check) {
  const end = Date.now() + 10000;
  while (!(await check())) {
    if (Date.now() >= end) throw new Error("timed out waiting for live totals");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

test("visible refresh updates both periods and the hero while retaining selection and focus", async () => {
  const first = JSON.parse(fixture("totals-populated.json"));
  const second = structuredClone(first);
  second.as_of = "2026-12-03T18:20:25Z";
  Object.assign(second.last_30_days, { jobs: 1, jobs_skipping: 0, projects: 1, checks: 2, skipped: 0, skipped_unknown: 0, net_saved_ms: -51656 });
  Object.assign(second.since_launch, { jobs: 1, jobs_skipping: 0, checks: 2, skipped: 0, skipped_unknown: 0, net_saved_ms: -51656 });
  let calls = 0;
  const { cdp, requests, problems } = await openHome(() => json(JSON.stringify(calls++ ? second : first)), { clock: true });
  await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').focus(); document.activeElement.click()`);
  assert.equal(await cdp.evaluate("testRefresh()"), 1);
  await until(async () => (await textOf(cdp, '[data-live="totals"]')).includes("18:20:25 UTC"));
  assert.equal(requests.length, 2);
  assert.deepEqual(await cdp.evaluate("testRequests"), [
    { url: `${COLLECTOR}/v1/totals`, credentials: "omit", cache: "no-store", signal: true },
    { url: `${COLLECTOR}/v1/totals`, credentials: "omit", cache: "no-store", signal: true },
  ]);
  assert.equal((await period(cdp, "since_launch")).hidden, false);
  assert.equal((await period(cdp, "since_launch")).counts, "2 checks in 1 job: 0 skipped and 2 ran, 12 Nov 2026 to 3 Dec 2026, UTC.");
  assert.equal(await cdp.evaluate(`document.activeElement.dataset.period`), "since_launch");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "0 of 2 checks skipped across 1 job in the last 30 days. See the totals");
  await cdp.evaluate(`document.querySelector('button[data-period="last_30_days"]').click()`);
  const last = await period(cdp, "last_30_days");
  assert.equal(last.rows[0][1], `\u221251${T}s`);
  assert.equal(last.rows[1][1], "1");
  assert.equal(requests.length, 2, "switching periods reads no new data");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("an older count cannot replace the last good one during rollout", async () => {
  const good = JSON.parse(fixture("totals-populated.json"));
  const older = JSON.parse(fixture("totals-empty.json"));
  older.as_of = "2026-12-03T18:20:04Z";
  const replies = [good, older, { ...good, as_of: "2026-12-03T18:20:20Z" }];
  const { cdp, problems } = await openHome(() => json(JSON.stringify(replies.shift())), { clock: true });
  for (const expected of ["unavailable", "ready"]) {
    assert.equal(await cdp.evaluate("testRefresh()"), 1);
    await until(async () => (await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`)) === expected);
    assert.equal(await numbersShown(cdp), true);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), expected === "unavailable");
    assert.equal((await textOf(cdp, '[data-live="totals"]')).includes("stale"), expected === "unavailable");
  }
  assert.deepEqual(problems, []);
  cdp.close();
});

test("failed refresh retains visibly stale values, recovers, and paused or empty clears them", async () => {
  const good = fixture("totals-populated.json");
  const replies = [json(good), bare(503), json(good), bare(410), json(good), json(fixture("totals-empty.json"))];
  const { cdp, requests, problems } = await openHome(() => replies.shift(), { clock: true });
  const advance = async (expected) => {
    const previous = requests.length;
    assert.equal(await cdp.evaluate("testRefresh()"), 1);
    await until(() => requests.length > previous);
    await until(async () => (await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`)) === expected);
  };
  await advance("unavailable");
  assert.match(await textOf(cdp, '[data-live="totals"]'), /Refresh failed.*stale.*3 Dec 2026, 18:20:05 UTC/);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.equal(await numbersShown(cdp), true);
  await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').click()`);
  assert.match(await textOf(cdp, '[data-live="totals"]'), /stale/);
  await advance("ready");
  assert.doesNotMatch(await textOf(cdp, '[data-live="totals"]'), /stale/);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), false);
  assert.equal((await period(cdp, "since_launch")).hidden, false);
  await advance("paused");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  await advance("ready");
  await advance("empty");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("refreshes move between counts-only and timed totals in the chosen period, and a bad timing group leaves the last share stale", async () => {
  const at = (name, asOf, change) => {
    const body = JSON.parse(fixture(name));
    body.as_of = asOf;
    change?.(body);
    return json(JSON.stringify(body));
  };
  const replies = [
    at("totals-populated.json", "2026-12-03T18:20:05Z"),
    at("totals-timed.json", "2026-12-03T18:20:15Z"),
    at("totals-timed.json", "2026-12-03T18:20:25Z", (b) => { b.since_launch.timed.net_saved_ms += 1; }),
    at("totals-timed-zero.json", "2026-12-03T18:20:35Z"),
  ];
  const { cdp, requests, problems } = await openHome(() => replies.shift(), { clock: true });
  const region = '[data-live="totals"]';
  const advance = async (done) => {
    const previous = requests.length;
    assert.equal(await cdp.evaluate("testRefresh()"), 1);
    await until(() => requests.length > previous);
    await until(done);
  };
  await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').focus(); document.activeElement.click()`);
  assert.equal((await period(cdp, "since_launch")).untimed, "No command-time baseline is available for this period.");

  await advance(async () => (await textOf(cdp, region)).includes("18:20:15 UTC"));
  let since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.rate, since.untimed], [false, "27.7%", null]);
  assert.equal(await cdp.evaluate(`document.activeElement.dataset.period`), "since_launch");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks skipped across 1,248 jobs in the last 30 days. See the totals");

  await advance(async () => (await cdp.evaluate(`document.querySelector('${region}').dataset.state`)) === "unavailable");
  since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.rate], [false, "27.7%"], "the last good share stays in view");
  assert.match(await textOf(cdp, region), /Refresh failed\. The totals above are stale; last successful count was 3 Dec 2026, 18:20:15 UTC\./);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);

  await advance(async () => (await textOf(cdp, region)).includes("18:20:35 UTC"));
  assert.equal(await cdp.evaluate(`document.querySelector('${region}').dataset.state`), "ready");
  since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.rate, since.bar], [false, null, null]);
  assert.equal(since.untimed, "No command-time baseline is available for this period: the 2 of 3,904 jobs with complete timings recorded no command time.");
  assert.doesNotMatch(await textOf(cdp, region), /stale/);
  assert.equal(requests.length, 4);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("hidden pages pause refreshes, and visibility return never overlaps a pending read", async () => {
  let calls = 0;
  const good = json(fixture("totals-populated.json"));
  const { cdp, requests, problems } = await openHome(() => ++calls === 2 ? undefined : good, { clock: true });
  await cdp.evaluate("testVisibility(true)");
  assert.equal(await cdp.evaluate("testRefresh()"), 0);
  assert.equal(requests.length, 1);
  const pending = cdp.nextEvent("Fetch.requestPaused");
  await cdp.evaluate("testVisibility(false)");
  const heldRequest = await pending;
  await cdp.evaluate("testVisibility(true); testVisibility(false)");
  assert.equal(requests.length, 2, "visibility does not overlap the pending request");
  await cdp.send("Fetch.fulfillRequest", {
    requestId: heldRequest.requestId,
    responseCode: good.status,
    responseHeaders: Object.entries(good.headers).map(([name, value]) => ({ name, value })),
    body: Buffer.from(good.body).toString("base64"),
  });
  await until(() => requests.length === 3);
  await until(async () => await cdp.evaluate("testTimers(15000)") === 1);
  assert.equal(requests.length, 3, "a visibility change while reading queues one refresh");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a stalled response times out and allows the next scheduled refresh", async () => {
  let calls = 0;
  const { cdp, requests, problems } = await openHome(() => ++calls === 1 ? undefined : json(fixture("totals-populated.json")), { clock: true, settle: false });
  await until(() => requests.length === 1);
  assert.equal(await cdp.evaluate("testTimeout()"), 1);
  await until(async () => await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`) === "unavailable");
  assert.equal(await cdp.evaluate("testRefresh()"), 1);
  await until(async () => await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`) === "ready");
  assert.equal(requests.length, 2);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("without scripts the page asks for nothing", async () => {
  const { cdp, requests } = await openHome(() => null, { scripts: false });
  assert.equal(requests.length, 0);
  cdp.close();
});

test("an offline copy, built with STOOP_SITE_COLLECTOR empty, asks for nothing and says so", async () => {
  assert.doesNotMatch(build(OFFLINE), /data-collector/);
  const { cdp, problems, requests, state } = await openHome(() => null, { clock: true });
  assert.equal(state, "off");
  await cdp.evaluate("testVisibility(true); testVisibility(false); testRefresh()");
  assert.equal(requests.length, 0, "no request to the collector");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "This copy of the site was built without a collector, so it asks for nothing and shows no numbers.\nThe published site reads the totals from the collector each time the page loads. How they are counted");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"] a').getAttribute("href")`), "docs/privacy.html#totals");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});
