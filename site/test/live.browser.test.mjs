// The live totals on the home page, in an isolated headless Chrome on the built site.
//
// The tests run on the published build, which reads https://metrics.stoop.build. Requests to the
// collector never leave the browser: the DevTools Fetch domain answers them from
// test/fixtures/collector. totals-populated, -empty and -incomplete are responses the collector's
// own code produced (collector/internal/totals, from reports accepted through its ingest path,
// with the clock at 2026-12-03T18:20:05Z) before it summed timings, so they carry no timed group.
// The totals-timed files were written by hand to the timed group's contract: the jobs whose
// reports carried a baseline, their checks, saved and overhead time, and that baseline, each
// within its period's own sums. They carry no work group, as the collector did before it summed
// Full and Ran. The totals-work files add one by hand to the work group's contract: the timed
// jobs that also reported Ran, their Full and their Ran, within the timed group. The headline is
// the period's own net, over every job, and the estimates come from it alone. The share, Full, Ran
// and Saved come from the work group alone. The timed group's net is never drawn. Every answer
// carries the collector's CORS header, so the page reads them as it would read the real collector.
// Expected text is written out by hand, so a formatting change shows up here. One test builds the
// offline copy, which names no collector. The Pages workflow uploads whatever the site tests leave
// in _site, so the hooks build the published site before and after the tests, and the last hook
// checks that it names the collector.
import { test, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { SITE, SITE_DIR } from "./support/build.mjs";
import { findChrome, launchChrome, newTarget, serveSite } from "./support/chrome.mjs";

const COLLECTOR = "https://metrics.stoop.build";
const TOTALS = "https://reports.stoop.build";
const FIXTURES = join(SITE, "test", "fixtures", "collector");
// Metrics fixtures are extended with the Reports contribution, already included in saved_ms.
const fixture = (name) => {
  const content = readFileSync(join(FIXTURES, name), "utf8");
  if (!name.startsWith("totals-")) return content;
  const body = JSON.parse(content);
  for (const key of ["last_30_days", "since_launch"]) {
    const w = body[key];
    w.planned = { from: w.from, saved_ms: 0 };
  }
  return JSON.stringify(body);
};
const T = "\u2009";

// Builds the site with STOOP_SITE_COLLECTOR set to `collector`, or unset when it is undefined,
// whatever this process's environment holds.
const build = (collector) => {
  const env = { ...process.env };
  delete env.STOOP_SITE_COLLECTOR;
  delete env.STOOP_SITE_TOTALS;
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
const totalsAnswer = (reply) => (request) => (request.url === `${TOTALS}/v1/totals` ? reply : null);
// Leaves the totals request pending, so the page stays in its loading state.
const held = (request) => (request.url === `${TOTALS}/v1/totals` ? undefined : null);
// Stoop's own README badge: its address, the report it opens, and an image to answer it with.
const BADGE = `${COLLECTOR}/b/w62jzlh2cyxatx6qmrkvehe5ap.svg`;
const REPORT = "https://reports.stoop.build/jwaldrip/stoop";
const IMAGE = {
  status: 200, headers: { "content-type": "image/svg+xml", "access-control-allow-origin": "*", "cache-control": "no-store" },
  body: `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="20"><rect width="180" height="20"/></svg>`,
};

let chrome;
let site;
before(async () => {
  build(PUBLISHED);
  chrome = await launchChrome(findChrome());
  site = await serveSite(SITE_DIR);
});
afterEach(() => chrome?.closePages());
after(async () => {
  await site?.close();
  await chrome?.close();
  assert.match(build(PUBLISHED), / data-collector="https:\/\/metrics\.stoop\.build"/, "the tests leave the published build in _site for the Pages workflow");
});

// Opens the home page with the collector answered by `answer`, and waits for the totals to settle
// unless `settle` is false. The badge loads once the page is scrolled near it, whenever that is, so
// it is answered by `badge` and listed apart: `requests` holds everything else asked of the collector.
async function openHome(answer, { scripts = true, settle = true, clock = false, badge = IMAGE } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  // The fixtures share one UTC timestamp. Keep the page clock ticking relative to it.
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: `(() => {
    const start = Date.parse("2026-12-03T18:20:05Z");
    let elapsed = 0;
    Date.now = () => start + Math.floor(performance.now()) + elapsed;
    window.testAdvanceClock = (ms) => { elapsed += ms; };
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
  const requests = [], badges = [];
  await cdp.intercept("https://*/*", (request) => {
    const own = request.url === BADGE;
    (own ? badges : requests).push(request);
    return own ? badge : answer(request);
  });
  const loaded = cdp.nextEvent("Page.loadEventFired");
  await cdp.send("Page.navigate", { url: `${site.origin}/index.html` });
  await loaded;
  const state = scripts && settle ? await settled(cdp, '[data-live="totals"]', ["loading"]) : null;
  return { cdp, problems, requests, badges, state };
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
// What one period shows: the net headline as [figure, what it is, how it was reached]; what that
// time comes to as [label, figure, working], or why nothing is estimated; what the work block
// compares, the share of Full that never ran and of which jobs, the named figures as [label, value]
// and the bar's parts as [part, width], or why there is no share; and the counts as [label, value,
// why].
const period = (cdp, name) => cdp.evaluate(`(() => {
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  if (!view) return null;
  const text = (selector, from = view) => from.querySelector(selector)?.textContent ?? null;
  const list = (selector, read) => { const found = [...view.querySelectorAll(selector)]; return found.length ? found.map(read) : null; };
  return {
    hidden: view.hidden,
    net: view.querySelector(".net") ? [text(".fig"), text(".of"), text(".net .why")] : null,
    estimates: list(".sum dl > div", (row) => [text("dt", row), text(".res", row), text(".how", row)]) ?? text(".sum"),
    compare: view.querySelector(".work")?.dataset.compare ?? null,
    rate: text(".rate"),
    of: text(".rate-of"),
    pair: list(".pair dl > div", (row) => [text("dt", row), text("dd", row)]),
    bar: list(".track .fill", (part) => [part.classList[1], part.style.width]),
    unmeasured: text(".unmeasured"),
    rows: list(".ledger > div", (row) => [text("dt", row), text("dd", row), text(".why", row)]) ?? [],
    note: text(".note"),
    state: text(":scope > .live-state"),
  };
})()`);
// Where one period's comparison sits once shown, from its rendered boxes: whether the bracket under
// Full's name spans the bar, Ran's share of the bar, how far Saved starts from where Ran ends,
// whether Saved reaches the bar's end, whether each name starts under its own part (or, when the
// part is too short for it, ends with it), whether the names stay apart and inside the block, and
// whether the page still fits.
const geometry = (cdp, name) => cdp.evaluate(`(() => {
  document.querySelector('button[data-period="${name}"]').click();
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  const box = (node) => node.getBoundingClientRect();
  const near = (a, b) => Math.abs(a - b) <= 0.75;
  const inked = (row) => { const r = document.createRange(); r.setStartBefore(row.querySelector("dt")); r.setEndAfter(row.querySelector("dd")); return box(r); };
  const work = box(view.querySelector(".work")), track = box(view.querySelector(".track"));
  const ran = box(view.querySelector(".fill.ran")), saved = box(view.querySelector(".fill.saved"));
  const [full, ranName, savedName] = [...view.querySelectorAll(".pair dl > div")].map(inked);
  const bracket = box(view.querySelector(".pair .full"));
  return {
    fullSpans: near(bracket.left, track.left) && near(bracket.right, track.right) && near(ran.left, track.left),
    ranShare: Math.round((ran.width / track.width) * 1000) / 1000,
    savedFromRan: Math.round(saved.left - ran.right),
    savedToEnd: near(saved.right, track.right),
    named: near(ranName.left, track.left) && (near(savedName.left, saved.left) || (savedName.width > saved.width - 1 && near(savedName.right, track.right))),
    apart: (ranName.right < savedName.left - 4 || ranName.bottom <= savedName.top) && full.bottom <= track.top && ranName.top >= track.bottom && savedName.top >= track.bottom,
    inBlock: [full, ranName, savedName].every((r) => r.left >= work.left - 0.5 && r.right <= work.right + 0.5),
    pageFits: document.documentElement.scrollWidth <= document.documentElement.clientWidth,
  };
})()`);
const WIDE = { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false };
const NARROW = { width: 390, height: 844, deviceScaleFactor: 2, mobile: true };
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
  assert.match(html, /<div class="board" data-live="totals" data-collector="https:\/\/metrics\.stoop\.build" data-totals="https:\/\/reports\.stoop\.build">/);
});

test("the section says which jobs count, that they are self-reported, and how each figure is reached, with its sources", async () => {
  const { cdp, problems } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  const intro = await textOf(cdp, "#totals .head");
  assert.match(intro, /every reported job and the prelaunch savings in published reports, public and private, from GitHub Actions, GitLab CI, CircleCI, Buildkite and Bitbucket Pipelines/);
  assert.match(intro, /Jobs report their own timings\./);
  const facts = Object.fromEntries(await cdp.evaluate(`[...document.querySelectorAll("#totals .fact")].map((f) => [f.querySelector("h4").textContent, f.querySelector("p").textContent])`));
  const net = facts["Net time saved"];
  assert.match(net, /recorded runtime minus the time Stoop took to reuse it/);
  assert.match(net, /deduct recorded job overhead on commands that ran/);
  assert.match(net, /prelaunch savings from published reports, counted once/);
  assert.match(net, /README badges count reported jobs only/);
  const work = facts["Full, Ran and Saved"];
  assert.match(work, /recorded runtimes of commands that stooped/);
  assert.match(work, /Ran measures the actual command work\. Saved is the difference\./);
  assert.match(work, /excludes runner setup, checkout, Stoop's own time and jobs without complete timings/);
  assert.doesNotMatch(work, /\bnet\b|overhead|percentage|without Stoop|with Stoop/i, "one reading of the comparison");
  assert.match(facts["Who can report"], /The provider verifies the sender, not the measurements/);
  assert.match(facts["Reporting controls"], /STOOP_REPORT=off .*job metrics/);
  assert.match(facts["Reporting controls"], /publish: 'off' .*hosted history/);
  // The model behind the estimates, and where each average is published.
  const energy = facts["Electricity and emissions"];
  assert.match(energy, /^These are estimates, not meter readings\./);
  assert.match(energy, /one 2-vCPU Linux runner at half load: 5\.4 W with data center overhead/);
  assert.match(energy, /460 g CO2e, rounded from Ember's 2025 world average of 458\.29 g/);
  assert.match(energy, /Actual power and emissions vary by runner, workload and location\./);
  assert.match(facts["Miles in a typical car"], /The US EPA says the average passenger vehicle emits about 400 g of CO2 per mile from its tailpipe\./);
  assert.deepEqual(await cdp.evaluate(`[...document.querySelectorAll("#totals .fact a[href^='https:']")].map((a) => a.href)`), [
    "https://docs.github.com/en/actions/reference/runners/github-hosted-runners",
    "https://www.cloudcarbonfootprint.org/docs/methodology/",
    "https://ourworldindata.org/grapher/carbon-intensity-electricity",
    "https://www.epa.gov/greenvehicles/greenhouse-gas-emissions-typical-passenger-vehicle#driving",
  ]);
  const badges = await textOf(cdp, "#totals .badges");
  assert.match(badges, /A badge shows one repository's net time saved over the last 30 UTC days, its first day included\./);
  assert.match(badges, /A repository's CI can claim its unlisted address unless the repository or owner is denied\./);
  assert.equal(await cdp.evaluate(`document.querySelectorAll("main form, main input").length`), 0);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the totals use a plain GET on load, and every number shown comes from the response", async () => {
  const { cdp, problems, requests, state } = await openHome(totalsAnswer(json(fixture("totals-work.json"))));
  assert.equal(state, "ready");
  assert.equal(requests.length, 1, "one initial request");
  const [request] = requests;
  assert.equal(request.method, "GET");
  assert.equal(request.url, `${TOTALS}/v1/totals`, "no query string, so nothing busts the cache");
  const names = Object.keys(request.headers).map((name) => name.toLowerCase());
  for (const name of ["authorization", "cookie", "content-type"]) assert.ok(!names.includes(name), `no ${name} header`);
  assert.deepEqual(names.filter((name) => name.startsWith("x-")), [], "no custom headers");
  // The headline is the period's own net, 1,014,908,300 ms over all 1,248 jobs, and the estimates
  // follow it: 281.919 h at 5.4 W is 1.522 kWh, at 460 g is 700.3 g, and over 400 g is 1.75 miles.
  // The share is Full less Ran over Full, from the work group alone: 700,000,000 of 2,000,000,000
  // is 35.0%. The timed group's net saving, 31.2% of its own baseline, is neither shown nor kept
  // anywhere.
  assert.deepEqual(await period(cdp, "last_30_days"), {
    hidden: false,
    net: ["1w, 4d, 17h, 55m", "net CI time saved in the last 30 days", `Across 1,248 reported jobs, 1w, 4d, 23h, 55m saved before 6h of recorded job overhead. 214 stooped checks had no recorded time and count as no saving. Includes 0${T}s of prelaunch savings from published reports. 4 Nov 2026 to 3 Dec 2026, UTC.`],
    estimates: [
      ["Electricity", `about 1.5${T}kWh`, "281.9 h × 5.4 W ÷ 1,000"],
      ["Emissions avoided", `about 700${T}g CO2e`, "1.52 kWh × 460 g CO2e per kWh"],
      ["Same as driving a typical car", `about 1.8${T}miles`, "700 g ÷ EPA's 400 g CO2 a mile"],
    ],
    compare: "ready",
    rate: "35.0%",
    of: "of command work never ran, in the 600 of 1,248 jobs with complete timings. Stoop's own time is on neither side.",
    pair: [["Full", "3w, 2d, 3h, 33m"], ["Ran", "2w, 1d, 1h, 7m"], ["Saved", "1w, 1d, 2h, 26m"]],
    bar: [["ran", "65%"], ["saved", "35%"]],
    unmeasured: null,
    rows: [
      ["Checks", "9,862", "7,377 stooped and 2,485 ran in reported jobs."],
      ["Repositories", "7", "That submitted job reports during these days, including their first day."],
      ["Inputs checked", "2,391,550", "Stoop checks recorded inputs before reusing a result."],
      ["Longest unchanged", "2d, 18h", "The age of the oldest result Stoop reused."],
    ],
    note: null,
    state: null,
  });
  assert.deepEqual(await period(cdp, "since_launch"), {
    hidden: true,
    net: ["4w, 5d, 11h, 4m", "net CI time saved since launch", `Across 3,904 reported jobs, 4w, 6d, 5h, 29m saved before 18h, 25m of recorded job overhead. 1,830 stooped checks had no recorded time and count as no saving. Includes 0${T}s of prelaunch savings from published reports. 1 Sep 2026 to 3 Dec 2026, UTC.`],
    estimates: [
      ["Electricity", `about 4.3${T}kWh`, "803.1 h × 5.4 W ÷ 1,000"],
      ["Emissions avoided", `about 2${T}kg CO2e`, "4.34 kWh × 460 g CO2e per kWh"],
      ["Same as driving a typical car", `about 5${T}miles`, "1.99 kg ÷ EPA's 400 g CO2 a mile"],
    ],
    compare: "ready",
    rate: "32.9%",
    of: "of command work never ran, in the 1,350 of 3,904 jobs with complete timings. Stoop's own time is on neither side.",
    pair: [["Full", "5w, 6d, 16h"], ["Ran", "3w, 6d, 23h"], ["Saved", "1w, 6d, 17h"]],
    bar: [["ran", "67.1%"], ["saved", "32.9%"]],
    unmeasured: null,
    rows: [
      ["Checks", "30,417", "22,105 stooped and 8,312 ran in reported jobs."],
      ["Inputs checked", "7,114,902", "Stoop checks recorded inputs before reusing a result."],
      ["Longest unchanged", "6d", "The age of the oldest result Stoop reused."],
    ],
    note: null,
    state: null,
  });
  // When the totals were counted stands with the controls, before any of the numbers.
  const text = await textOf(cdp, '[data-live="totals"]');
  assert.ok(text.startsWith("Last 30 days\nSince launch\nAs of 3 Dec 2026, 18:20:05 UTC.\n1w, 4d, 17h, 55m\n"), text);
  assert.doesNotMatch(text, /incomplete/);
  // Neither period, the hidden one included, holds the timed group's own net or a minus sign.
  const all = await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`);
  assert.doesNotMatch(all, /31\.2|27\.7|217 ?h|217\u2009h|\u2212/i);
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks stooped across 1,248 reported jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the bar is as long as Full, Saved takes up where Ran ends, and each is named under its own part, wide and narrow", async () => {
  const { cdp, problems } = await openHome(totalsAnswer(json(fixture("totals-work.json"))));
  const expected = { fullSpans: true, savedFromRan: 0, savedToEnd: true, named: true, apart: true, inBlock: true, pageFits: true };
  for (const metrics of [WIDE, { width: 960, height: 900, deviceScaleFactor: 1, mobile: false }, NARROW]) {
    await cdp.send("Emulation.setDeviceMetricsOverride", metrics);
    assert.deepEqual(await geometry(cdp, "last_30_days"), { ...expected, ranShare: 0.65 }, `30 days at ${metrics.width}px`);
    assert.deepEqual(await geometry(cdp, "since_launch"), { ...expected, ranShare: 0.671 }, `since launch at ${metrics.width}px`);
  }
  // The measurement can fail: Ran drawn shorter than its figure leaves a gap before Saved, and a
  // name pushed off its part is noticed.
  await cdp.evaluate(`document.querySelector('.view[data-period="since_launch"] .fill.ran').style.width = "50%"`);
  const broken = await geometry(cdp, "since_launch");
  assert.equal(broken.ranShare, 0.5);
  assert.notEqual(broken.savedFromRan, 0);
  await cdp.evaluate(`document.querySelector('.view[data-period="since_launch"] .pair').style.setProperty("--saved", "80%")`);
  assert.equal((await geometry(cdp, "since_launch")).named, false);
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
  assert.deepEqual([since.compare, since.rate, since.pair, since.bar], ["missing", null, null, null], "no Full and Ran, so no share");
  assert.equal(since.unmeasured, "Full and Ran timings are not available for this period.");
  assert.deepEqual(since.net, ["1h, 1m", "net CI time saved since launch", `Across 10 reported jobs, 1h, 3m saved before 2${T}min of recorded job overhead. Includes 0${T}s of prelaunch savings from published reports. 1 Sep 2026 to 3 Dec 2026, UTC.`]);
  assert.deepEqual(since.rows.map(([label, value]) => [label, value]), [["Checks", "60"], ["Inputs checked", "12,000"], ["Longest unchanged", "2h"]]);
  assert.equal(since.note, "The since-launch totals are incomplete: 3 days could not be verified, and 56 days are still being recovered. Days from 30 Oct 2026 on are complete.");
  // The warning comes before the numbers it is about.
  assert.equal(await cdp.evaluate(`document.querySelector('.view[data-period="since_launch"]').firstElementChild.className`), "note");
  assert.deepEqual([last.net, last.estimates], [null, null], "a period with no jobs has no headline and no estimate");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true, "no 30-day claim when the 30 days are quiet");
  assert.deepEqual(problems, []);
  cdp.close();
});

const NO_ESTIMATE = "No electricity, emissions or driving estimate: this period has no net saving to convert.";

test("a net loss says so and by how much, with nothing estimated from it and no minus sign, and developer counters stay hidden", async () => {
  // The negative timed response, whose 30-day net counters are below zero, with a work group in
  // each period. Full and Ran never go below zero, so a period can save command work and still
  // lose time net. The developer counters are the ones the collector's read contract test produces;
  // developer machines do not report, so the page shows none of them and adds none of them in.
  const body = JSON.parse(fixture("totals-timed-negative.json"));
  body.last_30_days.work = { jobs: 30, baseline_ms: 20_000_000, work_ms: 19_990_000 };
  body.since_launch.work = { jobs: 120, baseline_ms: 200_000_000, work_ms: 0 };
  body.last_30_days.developer = { checks: 3, skipped: 2, skipped_unknown: 0, saved_ms: 90_000, overhead_ms: 10_000, net_saved_ms: 80_000, largest_saved_ms: 90_000, longest_unchanged_s: 17, inputs_checked: 7 };
  const { cdp, problems, state } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  assert.equal(state, "ready");
  // Overhead of 2,064,500 ms against 1,190,000 ms saved is a loss of 874,500 ms. A loss rounds up.
  // 10 seconds of 20,000 is 0.05%, which rounds down to 0.0%, and Saved still draws a sliver.
  const last = await period(cdp, "last_30_days");
  assert.deepEqual(last.net, [`−15${T}min`, "in the last 30 days", `Across 58 reported jobs, recorded job overhead exceeded the time saved by 15${T}min. Includes 0${T}s of prelaunch savings from published reports. 4 Nov 2026 to 3 Dec 2026, UTC.`]);
  assert.equal(last.estimates, NO_ESTIMATE);
  assert.deepEqual([last.rate, last.pair, last.bar], ["0.0%", [["Full", "5h, 33m"], ["Ran", "5h, 33m"], ["Saved", `10${T}s`]], [["ran", "100%"], ["saved", "0.6%"]]]);
  // Since launch: 54,860,000 ms net. Everything skipped in the work group: Ran is zero and draws
  // nothing, and Saved is all of Full.
  const since = await period(cdp, "since_launch");
  assert.equal(since.net[0], "15h, 14m");
  assert.deepEqual([since.rate, since.pair, since.bar], ["100.0%", [["Full", "2d, 7h, 33m"], ["Ran", `0${T}s`], ["Saved", "2d, 7h, 33m"]], [["ran", "0%"], ["saved", "100%"]]]);
  const all = await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`);
  assert.match(all, /\u2212/, "a net loss carries its sign");
  assert.doesNotMatch(all, /developer/i);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the net headline counts every job, takes off all of Stoop's overhead, and says what is unknown", async () => {
  const HOUR = 3_600_000;
  const shown = async (change) => {
    const body = JSON.parse(fixture("totals-populated.json"));
    for (const w of [body.last_30_days, body.since_launch]) { change(w); w.net_saved_ms = w.saved_ms - w.overhead_ms; }
    const { cdp, problems, state } = await openHome(totalsAnswer(json(JSON.stringify(body))));
    assert.equal(state, "ready");
    const [last, since] = [await period(cdp, "last_30_days"), await period(cdp, "since_launch")];
    assert.deepEqual(problems, []);
    cdp.close();
    // One reading of the same counters in both periods.
    assert.deepEqual([since.net[0], since.estimates], [last.net[0], last.estimates]);
    assert.equal(last.net[2].split(" 4 Nov")[0], since.net[2].split(" 12 Nov")[0]);
    return [last.net[0], last.net[2].replace(` Includes 0${T}s of prelaunch savings from published reports.`, "").replace(" 4 Nov 2026 to 3 Dec 2026, UTC.", ""), last.estimates];
  };
  const jobs = (w, n) => Object.assign(w, { jobs: n, jobs_skipping: 0 });

  // What was saved is all taken back, and nothing was skipped: neither is a saving.
  assert.deepEqual(await shown((w) => Object.assign(w, { saved_ms: 5 * 60_000, overhead_ms: 5 * 60_000 })), ["No net saving", `Across 933 reported jobs, Stoop's overhead used all 5${T}min saved by stooped checks.`, NO_ESTIMATE]);
  assert.deepEqual(await shown((w) => { jobs(w, 1); Object.assign(w, { saved_ms: 0, overhead_ms: 0 }); }), ["No net saving", "Across 1 reported job, no checks saved time.", NO_ESTIMATE]);
  // Skips with no recorded time are named, one or many, whether or not anything was saved.
  assert.equal((await shown((w) => Object.assign(w, { saved_ms: 0, overhead_ms: 90_000, skipped_unknown: 1 })))[1], `Across 933 reported jobs, recorded job overhead exceeded the time saved by 2${T}min. 1 stooped check had no recorded time and counts as no saving.`);
  assert.equal((await shown((w) => Object.assign(w, { saved_ms: 3200, overhead_ms: 1300 })))[1],
    `Across 933 reported jobs, after 1,300${T}ms of recorded job overhead.`);
  // The smallest saving still counts, and reads as under the least figure shown, never as zero.
  assert.deepEqual(await shown((w) => Object.assign(w, { saved_ms: 1, overhead_ms: 0 })), [`1${T}ms`, "Across 933 reported jobs, with no job overhead recorded.", [
    ["Electricity", `under 0.0001${T}kWh`, "0.0000002778 h × 5.4 W ÷ 1,000"],
    ["Emissions avoided", `under 0.01${T}g CO2e`, "0.0000000015 kWh × 460 g CO2e per kWh"],
    ["Same as driving a typical car", `under 0.01${T}miles`, "0.00000069 g ÷ EPA's 400 g CO2 a mile"],
  ]]);
  // A mile is one mile: 400 g over 460 g per kWh is 0.8696 kWh, which 5.4 W takes 161.03 h to use.
  assert.deepEqual((await shown((w) => Object.assign(w, { saved_ms: 579_710_145, overhead_ms: 0 })))[2], [
    ["Electricity", `about 0.87${T}kWh`, "161 h × 5.4 W ÷ 1,000"],
    ["Emissions avoided", `about 400${T}g CO2e`, "0.87 kWh × 460 g CO2e per kWh"],
    ["Same as driving a typical car", `about 1${T}mile`, "400 g ÷ EPA's 400 g CO2 a mile"],
  ]);
  assert.deepEqual(await shown((w) => Object.assign(w, { saved_ms: 1_248_500 * HOUR, overhead_ms: 13_000 * HOUR })), ["141y, 2w, 4h", `Across 933 reported jobs, 142y, 27w, 1d, 20h saved before 1y, 25w, 1d, 16h of recorded job overhead.`, [
    ["Electricity", `about 6,700${T}kWh`, "1,235,500 h × 5.4 W ÷ 1,000"],
    ["Emissions avoided", `about 3,100${T}kg CO2e`, "6,670 kWh × 460 g CO2e per kWh"],
    ["Same as driving a typical car", `about 7,700${T}miles`, "3,070 kg ÷ EPA's 400 g CO2 a mile"],
  ]]);
});

test("subsecond Full, Ran and Saved keep their milliseconds instead of reading as zero", async () => {
  const body = JSON.parse(fixture("totals-work.json"));
  body.last_30_days.work = { jobs: 1, baseline_ms: 999, work_ms: 445 };
  body.since_launch.work = { jobs: 1, baseline_ms: 1000, work_ms: 999 };
  const { cdp, problems } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  const last = await period(cdp, "last_30_days");
  assert.deepEqual([last.rate, last.pair, last.bar], ["55.4%", [["Full", `999${T}ms`], ["Ran", `445${T}ms`], ["Saved", `554${T}ms`]], [["ran", "44.6%"], ["saved", "55.4%"]]]);
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.rate, since.pair, since.bar], ["0.1%", [["Full", `1${T}s`], ["Ran", `999${T}ms`], ["Saved", `1${T}ms`]], [["ran", "99.9%"], ["saved", "0.6%"]]]);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("an older collector's totals keep their net and counts, and show no share and no Full or Ran", async () => {
  // These totals predate timings. Their 74.8% of checks skipped must not stand in for a share of
  // time, so neither period shows a percentage or a bar.
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  assert.equal(state, "ready");
  assert.deepEqual(await period(cdp, "last_30_days"), {
    hidden: false,
    net: ["1w, 2d, 3h, 46m", "net CI time saved in the last 30 days", `Across 933 reported jobs, 1w, 2d, 8h, 6m saved before 4h, 20m of recorded job overhead. Includes 0${T}s of prelaunch savings from published reports. 4 Nov 2026 to 3 Dec 2026, UTC.`],
    estimates: [
      ["Electricity", `about 1.2${T}kWh`, "219.8 h × 5.4 W ÷ 1,000"],
      ["Emissions avoided", `about 550${T}g CO2e`, "1.19 kWh × 460 g CO2e per kWh"],
      ["Same as driving a typical car", `about 1.4${T}miles`, "546 g ÷ EPA's 400 g CO2 a mile"],
    ],
    compare: "missing",
    rate: null,
    of: null,
    pair: null,
    bar: null,
    unmeasured: "Full and Ran timings are not available for this period.",
    rows: [
      ["Checks", "7,419", "5,553 stooped and 1,866 ran in reported jobs."],
      ["Repositories", "5", "That submitted job reports during these days, including their first day."],
      ["Inputs checked", "1,763,820", "Stoop checks recorded inputs before reusing a result."],
      ["Longest unchanged", "22h", "The age of the oldest result Stoop reused."],
    ],
    note: null,
    state: null,
  });
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.compare, since.rate, since.pair, since.bar], ["missing", null, null, null]);
  assert.equal(since.unmeasured, "Full and Ran timings are not available for this period.");
  assert.equal(since.net[2], `Across 933 reported jobs, 1w, 2d, 8h, 6m saved before 4h, 20m of recorded job overhead. Includes 0${T}s of prelaunch savings from published reports. 12 Nov 2026 to 3 Dec 2026, UTC.`);
  assert.deepEqual(since.rows.map(([label]) => label), ["Checks", "Inputs checked", "Longest unchanged"], "no repository count for since launch");
  assert.doesNotMatch(await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`), /%/, "no percentage in either period");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "5,553 of 7,419 checks stooped across 933 reported jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("timings without Full and Ran show no share, never the timed group's own net, and no minus sign", async () => {
  // The collector before the work group: its timed group holds a net saving after overhead, 31.2%
  // and 27.7% of its baselines in one response and a net loss in the other. None of it is drawn:
  // the headline is the period's net over every job, with or without timings.
  for (const [name, nets] of [["totals-timed.json", ["1w, 4d, 17h, 55m", "4w, 5d, 11h, 4m"]], ["totals-timed-negative.json", [`−15${T}min`, "15h, 14m"]]]) {
    const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture(name))));
    assert.equal(state, "ready", name);
    for (const p of ["last_30_days", "since_launch"]) {
      const shown = await period(cdp, p);
      assert.deepEqual([shown.compare, shown.rate, shown.of, shown.pair, shown.bar], ["missing", null, null, null, null], `${name} ${p}`);
      assert.equal(shown.unmeasured, "Full and Ran timings are not available for this period.", `${name} ${p}`);
      assert.equal(shown.net[0], nets[p === "last_30_days" ? 0 : 1], `${name} ${p}`);
    }
    const all = await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`);
    assert.doesNotMatch(all, /%|217\u2009h|extra|spent/i, name);
    assert.deepEqual(problems, [], name);
    cdp.close();
  }
});

test("with no jobs reporting Full and Ran, or no command work in them, a period keeps its counts but shows no share", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-work-zero.json"))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.deepEqual([last.compare, last.rate, last.of, last.pair, last.bar], ["none", null, null, null, null]);
  assert.equal(last.unmeasured, "Full and Ran timings are not available for this period: 0 of 1,248 jobs had complete timings.");
  assert.deepEqual(last.rows[0], ["Checks", "9,862", "7,377 stooped and 2,485 ran in reported jobs."]);
  assert.equal(last.net[0], "1w, 4d, 17h, 55m", "the net does not depend on complete timings");
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.compare, since.rate, since.of, since.pair, since.bar], ["zero", null, null, null, null]);
  assert.equal(since.unmeasured, "There is no command work to compare for this period: the 2 of 3,904 jobs with complete timings recorded none.");
  assert.doesNotMatch(await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`), /%/, "no percentage in either period");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks stooped across 1,248 reported jobs in the last 30 days. See the totals");
  assert.deepEqual(problems, []);
  cdp.close();

  // A period without a work group is read on its own: the other keeps its share, either way round.
  for (const [missing, kept, rate] of [["since_launch", "last_30_days", "35.0%"], ["last_30_days", "since_launch", "32.9%"]]) {
    const mixed = JSON.parse(fixture("totals-work.json"));
    delete mixed[missing].work;
    const second = await openHome(totalsAnswer(json(JSON.stringify(mixed))));
    assert.equal(second.state, "ready", missing);
    assert.equal((await period(second.cdp, kept)).rate, rate, missing);
    const other = await period(second.cdp, missing);
    assert.deepEqual([other.compare, other.rate, other.unmeasured], ["missing", null, "Full and Ran timings are not available for this period."], missing);
    assert.deepEqual(second.problems, [], missing);
    second.cdp.close();
  }
});

// Whether a figure of a period stays inside its column, measured on its rendered text.
const figureFits = (cdp, name, figure, column) => cdp.evaluate(`document.fonts.ready.then(() => {
  document.querySelector('button[data-period="${name}"]').click();
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  const range = document.createRange();
  range.selectNodeContents(view.querySelector("${figure}"));
  const text = range.getBoundingClientRect(), column = view.querySelector("${column}").getBoundingClientRect();
  return text.width > 0 && text.left >= column.left - 0.5 && text.right <= column.right + 0.5;
})`);
// The words of the section that touch the falcon in the photograph behind them. Its own box, as
// fractions of the 1536 by 1024 photograph, was measured from its pixels.
const wordsOnFalcon = (cdp) => cdp.evaluate(`document.fonts.ready.then(() => {
  const img = document.querySelector("#totals .sky img"), b = img.getBoundingClientRect();
  const [px, py] = getComputedStyle(img).objectPosition.split(" ").map((v) => parseFloat(v) / 100);
  const k = Math.max(b.width / 1536, b.height / 1024), w = 1536 * k, h = 1024 * k;
  const left = b.left + (b.width - w) * px, top = b.top + (b.height - h) * py;
  const bird = { left: left + 0.7565 * w, right: left + 0.8203 * w, top: top + 0.1816 * h, bottom: top + 0.2569 * h };
  const hits = [];
  const walk = document.createTreeWalker(document.querySelector("#totals .inner"), NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walk.nextNode())) {
    if (!node.data.trim()) continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    for (const r of range.getClientRects()) if (r.width > 1 && r.left < bird.right && r.right > bird.left && r.top < bird.bottom && r.bottom > bird.top) hits.push(node.data.trim());
  }
  return { inView: bird.left >= 0 && bird.right <= innerWidth, hits };
})`);

// Pairs of the totals' words drawn over one another, from their rendered boxes. The headline is
// taken by its line, since its face's own box is far taller than its figures.
const wordsOverWords = (cdp) => cdp.evaluate(`document.fonts.ready.then(() => {
  const boxes = [], hits = [];
  const walk = document.createTreeWalker(document.querySelector('[data-live="totals"]'), NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walk.nextNode())) {
    if (!node.data.trim()) continue;
    const line = node.parentElement.closest(".fig");
    const range = document.createRange();
    range.selectNodeContents(node);
    for (const r of line ? [line.getBoundingClientRect()] : range.getClientRects()) if (r.width > 1) boxes.push([node.data.trim(), r, line]);
  }
  for (const [i, [a, p, first]] of boxes.entries()) for (const [b, q, second] of boxes.slice(i + 1)) {
    if (first && first === second) continue;
    const wide = Math.min(p.right, q.right) - Math.max(p.left, q.left), high = Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top);
    if (wide > 1 && high > Math.min(p.height, q.height) * 0.45) hits.push(a + " over " + b);
  }
  return hits;
})`);

test("no words of the totals cross each other or the page's edge at any width, however long the figures grow", async () => {
  const long = JSON.parse(fixture("totals-work.json"));
  Object.assign(long.last_30_days, { jobs: 98_765_432, checks: 987_654_321, skipped: 876_543_210, skipped_unknown: 54_321, inputs_checked: 9_876_543_210_123, saved_ms: 1_248_500 * 3_600_000, overhead_ms: 13_000 * 3_600_000, net_saved_ms: 1_235_500 * 3_600_000 });
  for (const body of [fixture("totals-work.json"), JSON.stringify(long), fixture("totals-timed-negative.json")]) {
    const { cdp, problems } = await openHome(totalsAnswer(json(body)));
    for (const width of [1920, 1440, 1100, 901, 820, 760, 700, 640, 600, 560, 521, 390, 320]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 600 });
      assert.deepEqual(await wordsOverWords(cdp), [], `at ${width}px`);
      assert.equal(await cdp.evaluate(`document.documentElement.scrollWidth <= document.documentElement.clientWidth`), true, `at ${width}px`);
    }
    assert.deepEqual(problems, []);
    cdp.close();
  }
  // The measurement can fail: three estimates forced across a phone run into each other.
  const { cdp } = await openHome(totalsAnswer(json(fixture("totals-work.json"))));
  await cdp.send("Emulation.setDeviceMetricsOverride", NARROW);
  await cdp.evaluate(`(document.querySelector(".sum dl").style.cssText = "grid-template-columns: repeat(3, 60px)", true)`);
  assert.notDeepEqual(await wordsOverWords(cdp), []);
  cdp.close();
});

test("the headline is level with the falcon at a desk and clear of it everywhere, however long it grows", async () => {
  const long = JSON.parse(fixture("totals-populated.json"));
  Object.assign(long.last_30_days, { saved_ms: 1_248_500 * 3_600_000, overhead_ms: 13_000 * 3_600_000, net_saved_ms: 1_235_500 * 3_600_000, skipped_unknown: 5000 });
  for (const [body, figure] of [[fixture("totals-work.json"), "1w, 4d, 17h, 55m"], [JSON.stringify(long), "141y, 2w, 4h"]]) {
    const { cdp, problems } = await openHome(totalsAnswer(json(body)));
    assert.equal((await period(cdp, "last_30_days")).net[0], figure);
    for (const [width, height] of [[1920, 1080], [1440, 900], [1024, 768], [901, 900], [768, 1024], [390, 844], [320, 640]]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 });
      const at = `${figure} at ${width}px`;
      assert.equal(await figureFits(cdp, "last_30_days", ".fig", ".net"), true, at);
      assert.deepEqual(await wordsOnFalcon(cdp), { inView: true, hits: [] }, at);
      assert.equal(await cdp.evaluate(`document.documentElement.scrollWidth <= document.documentElement.clientWidth`), true, at);
    }
    // Both measurements can fail: a headline drawn past its column, and one drawn over the bird.
    await cdp.send("Emulation.setDeviceMetricsOverride", WIDE);
    await cdp.evaluate(`document.querySelector('.view[data-period="last_30_days"] .fig').style.fontSize = "60rem"`);
    assert.equal(await figureFits(cdp, "last_30_days", ".fig", ".net"), false);
    assert.notDeepEqual((await wordsOnFalcon(cdp)).hits, []);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("the photograph ends above the words that follow when there are no numbers, and nothing below moves when they arrive", async () => {
  // From the section's own top: the line under the hero appears with the numbers and moves it.
  const edges = (cdp) => cdp.evaluate(`document.fonts.ready.then(() => {
    const top = document.querySelector("#totals").getBoundingClientRect().top;
    return { sky: Math.round(document.querySelector("#totals .sky").getBoundingClientRect().bottom - top), words: Math.round(document.querySelector("#totals .facts").getBoundingClientRect().top - top) };
  })`);
  for (const [name, reply] of [["paused", bare(410)], ["unreachable", null], ["empty", json(fixture("totals-empty.json"))], ["no jobs in the period shown", json(fixture("totals-incomplete.json"))]]) {
    const { cdp, problems } = await openHome(totalsAnswer(reply));
    await cdp.send("Emulation.setDeviceMetricsOverride", WIDE);
    const { sky, words } = await edges(cdp);
    assert.ok(sky <= words, `${name}: the photograph ends at ${sky} and the words start at ${words}`);
    assert.deepEqual(problems, [], name);
    cdp.close();
  }
  const { cdp, problems } = await openHome(held, { settle: false });
  await cdp.send("Emulation.setDeviceMetricsOverride", WIDE);
  const waiting = await edges(cdp);
  cdp.close();
  const second = await openHome(totalsAnswer(json(fixture("totals-work.json"))));
  await second.cdp.send("Emulation.setDeviceMetricsOverride", WIDE);
  const ready = await edges(second.cdp);
  assert.equal(waiting.sky, ready.sky);
  assert.ok(Math.abs(waiting.words - ready.words) <= 40, `the words start at ${waiting.words} while reading and ${ready.words} after`);
  assert.deepEqual([problems, second.problems], [[], []]);
  second.cdp.close();
});

test("the share is exact and rounds down, and the longest one still fits its column", async () => {
  const answer = (change) => {
    const body = JSON.parse(fixture("totals-work.json"));
    change(body);
    return totalsAnswer(json(JSON.stringify(body)));
  };
  // Over 30 days Ran equals Full, so nothing is saved. Since launch, 1000 times Saved over Full
  // is 111 less 1/Full: floating point rounds that up to 111, and the page must show 11.0.
  let { cdp, problems } = await openHome(answer((b) => {
    b.last_30_days.work.work_ms = b.last_30_days.work.baseline_ms;
    b.since_launch.timed.baseline_ms = 9_007_199_254_740_991;
    b.since_launch.work = { jobs: 1, baseline_ms: 9_007_199_254_740_991, work_ms: 8_007_400_137_464_741 };
  }));
  const last = await period(cdp, "last_30_days");
  assert.deepEqual([last.rate, last.pair, last.bar], ["0.0%", [["Full", "3w, 2d, 3h, 33m"], ["Ran", "3w, 2d, 3h, 33m"], ["Saved", `0${T}s`]], [["ran", "100%"], ["saved", "0%"]]]);
  const since = await period(cdp, "since_launch");
  assert.deepEqual([since.rate, since.bar], ["11.0%", [["ran", "89%"], ["saved", "11%"]]]);
  // The largest sums keep every figure whole and the page unscrolled at the narrowest width.
  await cdp.send("Emulation.setDeviceMetricsOverride", NARROW);
  const narrow = await geometry(cdp, "since_launch");
  assert.deepEqual([narrow.fullSpans, narrow.named, narrow.apart, narrow.inBlock, narrow.pageFits], [true, true, true, true, true]);
  assert.deepEqual(problems, []);
  cdp.close();

  // Everything saved: Ran is zero, and the longest share, 100.0%, fits beside the counts, where the
  // two columns are tightest, and on a phone. Its names stay apart with no Ran left in the bar.
  ({ cdp, problems } = await openHome(answer((b) => { b.last_30_days.work.work_ms = 0; })));
  assert.equal((await period(cdp, "last_30_days")).rate, "100.0%");
  for (const metrics of [WIDE, { width: 920, height: 900, deviceScaleFactor: 1, mobile: false }, NARROW]) {
    await cdp.send("Emulation.setDeviceMetricsOverride", metrics);
    assert.equal(await figureFits(cdp, "last_30_days", ".rate", ".work"), true, `at ${metrics.width}px`);
    assert.equal((await geometry(cdp, "last_30_days")).apart, true, `at ${metrics.width}px`);
  }
  // The measurement can fail: a share drawn larger than its column runs past it.
  await cdp.send("Emulation.setDeviceMetricsOverride", WIDE);
  await cdp.evaluate(`document.querySelector('.view[data-period="last_30_days"] .rate').style.fontSize = "40rem"`);
  assert.equal(await figureFits(cdp, "last_30_days", ".rate", ".work"), false);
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


test("a Full and Ran group that does not fit its timings makes the whole answer unreadable", async () => {
  const unreadable = "The collector's answer could not be read, so the totals cannot be shown.";
  const cases = [
    ["a null group", (b) => { b.last_30_days.work = null; }],
    ["a list", (b) => { b.last_30_days.work = [600, 2_000_000_000, 1_300_000_000]; }],
    ["a group without timings", (b) => { delete b.since_launch.timed; }],
    ["a fractional count", (b) => { b.since_launch.work.jobs = 1.5; }],
    ["a negative Full", (b) => { b.last_30_days.work.baseline_ms = -1; }],
    ["a negative Ran", (b) => { b.last_30_days.work.work_ms = -1; }],
    ["Full written as text", (b) => { b.last_30_days.work.baseline_ms = "2000000000"; }],
    ["an unsafe Ran", (b) => { b.since_launch.work.work_ms = 2 ** 53; }],
    ["no Ran", (b) => { delete b.last_30_days.work.work_ms; }],
    ["more jobs than the timed jobs", (b) => { b.last_30_days.work.jobs = b.last_30_days.timed.jobs + 1; }],
    ["more Full than the timed baseline", (b) => { b.since_launch.work.baseline_ms = b.since_launch.timed.baseline_ms + 1; }],
    ["Ran above Full", (b) => { b.last_30_days.work.work_ms = b.last_30_days.work.baseline_ms + 1; }],
    ["no jobs but Full", (b) => { b.last_30_days.work = { jobs: 0, baseline_ms: 1, work_ms: 0 }; }],
    ["no jobs but Ran", (b) => { b.since_launch.work = { jobs: 0, baseline_ms: 0, work_ms: 1 }; }],
  ];
  for (const [name, change] of cases) {
    const body = JSON.parse(fixture("totals-work.json"));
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
    // The headline is the net and names the overhead taken off it, so the three have to agree.
    ["unavailable", altered((b) => { b.last_30_days.net_saved_ms += 1; }), unreadable],
    ["unavailable", altered((b) => { b.since_launch.overhead_ms += 1; }), unreadable],
    ["unavailable", altered((b) => { delete b.last_30_days.net_saved_ms; }), unreadable],
    ["unavailable", altered((b) => { delete b.last_30_days.planned; }), unreadable],
    ["unavailable", altered((b) => { delete b.since_launch.planned; }), unreadable],
    ["unavailable", altered((b) => { b.last_30_days.planned.saved_ms = b.last_30_days.saved_ms + 1; }), unreadable],
    ["unavailable", altered((b) => { b.last_30_days.planned.from = "2026-11-03"; }), unreadable],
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
  const lost = { jobs: 1, jobs_skipping: 0, checks: 2, skipped: 0, skipped_unknown: 0, saved_ms: 0, overhead_ms: 51656, net_saved_ms: -51656 };
  Object.assign(second.last_30_days, lost, { projects: 1 });
  Object.assign(second.since_launch, lost, { overhead_ms: 7_200_000, saved_ms: 10_800_000, net_saved_ms: 3_600_000 });
  let calls = 0;
  const { cdp, requests, problems } = await openHome(() => json(JSON.stringify(calls++ ? second : first)), { clock: true });
  await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').focus(); document.activeElement.click()`);
  assert.equal(await cdp.evaluate("testRefresh()"), 1);
  await until(async () => (await textOf(cdp, '[data-live="totals"]')).includes("18:20:25 UTC"));
  assert.equal(requests.length, 2);
  assert.deepEqual(await cdp.evaluate("testRequests"), [
    { url: `${TOTALS}/v1/totals`, credentials: "omit", cache: "no-store", signal: true },
    { url: `${TOTALS}/v1/totals`, credentials: "omit", cache: "no-store", signal: true },
  ]);
  // Net and estimates move in both periods at once, each from its own counters.
  const since = await period(cdp, "since_launch");
  assert.equal(since.hidden, false);
  assert.deepEqual(since.rows[0], ["Checks", "2", "0 stooped and 2 ran in reported jobs."]);
  assert.deepEqual(since.net, ["1h", "net CI time saved since launch", `Across 1 reported job, 3h saved before 2h of recorded job overhead. Includes 0${T}s of prelaunch savings from published reports. 12 Nov 2026 to 3 Dec 2026, UTC.`]);
  assert.deepEqual(since.estimates, [
    ["Electricity", `about 0.0054${T}kWh`, "1 h × 5.4 W ÷ 1,000"],
    ["Emissions avoided", `about 2.5${T}g CO2e`, "0.0054 kWh × 460 g CO2e per kWh"],
    ["Same as driving a typical car", `under 0.01${T}miles`, "2.48 g ÷ EPA's 400 g CO2 a mile"],
  ]);
  assert.equal(await cdp.evaluate(`document.activeElement.dataset.period`), "since_launch");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "0 of 2 checks stooped across 1 reported job in the last 30 days. See the totals");
  await cdp.evaluate(`document.querySelector('button[data-period="last_30_days"]').click()`);
  const last = await period(cdp, "last_30_days");
  assert.deepEqual(last.rows[1], ["Repositories", "1", "That submitted job reports during these days, including their first day."]);
  assert.deepEqual(last.net, [`−52${T}s`, "in the last 30 days", `Across 1 reported job, recorded job overhead exceeded the time saved by 52${T}s. Includes 0${T}s of prelaunch savings from published reports. 4 Nov 2026 to 3 Dec 2026, UTC.`]);
  assert.equal(last.estimates, NO_ESTIMATE, "the last estimate does not outlive the saving it came from");
  assert.match(await cdp.evaluate(`document.querySelector('[data-live="totals"]').textContent`), /\u2212/, "a loss keeps its sign");
  assert.equal(requests.length, 2, "switching periods reads no new data");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("planned savings can be the only contribution and name their retained start", async () => {
  const body = JSON.parse(fixture("totals-empty.json"));
  const saved = (934 * 60 + 40) * 60_000;
  Object.assign(body.last_30_days, { saved_ms: saved, net_saved_ms: saved, planned: { from: "2026-11-10", saved_ms: saved } });
  Object.assign(body.since_launch, { from: "2026-09-01", saved_ms: saved, net_saved_ms: saved, planned: { from: "2026-09-05", saved_ms: saved } });
  const { cdp, state, problems } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  assert.equal(state, "ready");
  const last = await period(cdp, "last_30_days");
  assert.equal(last.net[0], "5w, 3d, 22h, 40m");
  assert.match(last.net[2], /Across 0 reported jobs/);
  assert.match(last.net[2], /Includes 5w, 3d, 22h, 40m of prelaunch savings from published reports, available from 10 Nov 2026/);
  const since = await period(cdp, "since_launch");
  assert.equal(since.net[0], "5w, 3d, 22h, 40m");
  assert.match(since.net[2], /available from 5 Sep 2026/);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("repeated observations stay current within the freshness bound, then become stale", async () => {
  const body = fixture("totals-populated.json");
  const { cdp, requests, problems } = await openHome(totalsAnswer(json(body)), { clock: true });
  for (const elapsed of [15000, 15000, 15000]) {
    const previous = requests.length;
    await cdp.evaluate(`testAdvanceClock(${elapsed}); testRefresh()`);
    await until(() => requests.length > previous);
    await until(async () => (await cdp.evaluate("testTimers(15000)")) === 1);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`), "ready");
  }
  await cdp.evaluate("testAdvanceClock(16000); testRefresh()");
  await until(async () => (await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`)) === "unavailable");
  assert.match(await textOf(cdp, '[data-live="totals"]'), /Refresh failed.*stale/);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a custom collector keeps its totals endpoint and accepts older metrics responses", async () => {
  const custom = "https://custom.stoop.build";
  const html = build(custom);
  try {
    assert.match(html, /data-collector="https:\/\/custom\.stoop\.build" data-totals="https:\/\/custom\.stoop\.build"/);
    const body = JSON.parse(fixture("totals-populated.json"));
    delete body.last_30_days.planned;
    delete body.since_launch.planned;
    const { cdp, requests, state, problems } = await openHome((request) =>
      request.url === `${custom}/v1/totals` ? json(JSON.stringify(body)) : null);
    assert.equal(state, "ready");
    assert.equal(requests[0].url, `${custom}/v1/totals`);
    assert.match((await period(cdp, "last_30_days")).net[2], /Prelaunch savings are unavailable and are not included/);
    assert.deepEqual(problems, []);
  } finally {
    // Closing the CDP socket alone leaves the page requesting files as the build removes them.
    await chrome.closePages();
    build(PUBLISHED);
  }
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
  // A failed refresh retains the most recent successful observation.
  const reading = (as_of, name = "totals-populated.json") => json(JSON.stringify({ ...JSON.parse(fixture(name)), as_of }));
  const replies = [
    reading("2026-12-03T18:20:05Z"), bare(503), reading("2026-12-03T18:20:15Z"),
    bare(410), reading("2026-12-03T18:20:25Z"), reading("2026-12-03T18:20:35Z", "totals-empty.json"),
  ];
  const { cdp, requests, problems } = await openHome(() => replies.shift(), { clock: true });
  const advance = async (expected) => {
    const previous = requests.length;
    assert.equal(await cdp.evaluate("testRefresh()"), 1);
    await until(() => requests.length > previous);
    await until(async () => (await cdp.evaluate(`document.querySelector('[data-live="totals"]').dataset.state`)) === expected);
  };
  await advance("unavailable");
  // The warning replaces the time they were counted, before the numbers, which lose their white.
  const stale = await textOf(cdp, '[data-live="totals"]');
  assert.match(stale, /^Last 30 days\nSince launch\nRefresh failed\. The totals below are stale; last successful count was 3 Dec 2026, 18:20:05 UTC\.\n1w, 2d, 3h, 46m\n/);
  assert.doesNotMatch(stale, /As of/);
  const ink = () => cdp.evaluate(`getComputedStyle(document.querySelector('.view:not([hidden]) .fig')).color`);
  assert.equal(await ink(), "rgb(181, 193, 204)");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.equal(await numbersShown(cdp), true);
  await cdp.evaluate(`document.querySelector('button[data-period="since_launch"]').click()`);
  assert.match(await textOf(cdp, '[data-live="totals"]'), /stale/);
  await advance("ready");
  assert.doesNotMatch(await textOf(cdp, '[data-live="totals"]'), /stale/);
  assert.equal(await ink(), "rgb(243, 246, 248)");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), false);
  assert.equal((await period(cdp, "since_launch")).hidden, false);
  await advance("paused");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  await advance("ready");
  assert.match(await textOf(cdp, '[data-live="totals"]'), /18:20:25 UTC/);
  await advance("empty");
  assert.match(await textOf(cdp, '[data-live="totals"]'), /18:20:35 UTC/);
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("refreshes move between counts-only and Full and Ran totals in the chosen period, and a bad work group leaves the last share stale", async () => {
  const at = (name, asOf, change) => {
    const body = JSON.parse(fixture(name));
    body.as_of = asOf;
    change?.(body);
    return json(JSON.stringify(body));
  };
  const replies = [
    at("totals-populated.json", "2026-12-03T18:20:05Z"),
    at("totals-work.json", "2026-12-03T18:20:15Z"),
    at("totals-work.json", "2026-12-03T18:20:25Z", (b) => { b.since_launch.work.work_ms = b.since_launch.work.baseline_ms + 1; }),
    at("totals-work-zero.json", "2026-12-03T18:20:35Z"),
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
  assert.equal((await period(cdp, "since_launch")).unmeasured, "Full and Ran timings are not available for this period.");

  await advance(async () => (await textOf(cdp, region)).includes("18:20:15 UTC"));
  let since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.compare, since.rate, since.unmeasured], [false, "ready", "32.9%", null]);
  assert.equal(await cdp.evaluate(`document.activeElement.dataset.period`), "since_launch");
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "7,377 of 9,862 checks stooped across 1,248 reported jobs in the last 30 days. See the totals");

  await advance(async () => (await cdp.evaluate(`document.querySelector('${region}').dataset.state`)) === "unavailable");
  since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.rate], [false, "32.9%"], "the last good share stays in view");
  assert.match(await textOf(cdp, region), /Refresh failed\. The totals below are stale; last successful count was 3 Dec 2026, 18:20:15 UTC\./);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);

  await advance(async () => (await textOf(cdp, region)).includes("18:20:35 UTC"));
  assert.equal(await cdp.evaluate(`document.querySelector('${region}').dataset.state`), "ready");
  since = await period(cdp, "since_launch");
  assert.deepEqual([since.hidden, since.compare, since.rate, since.pair], [false, "zero", null, null]);
  assert.equal(since.unmeasured, "There is no command work to compare for this period: the 2 of 3,904 jobs with complete timings recorded none.");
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

const toBadge = (cdp) => cdp.evaluate(`document.querySelector('[data-live="badge"]').scrollIntoView({ block: "center" })`);

test("the page shows one badge, Stoop's own, asked for without credentials once the reader comes to it, and it opens the report", async () => {
  const { cdp, problems, requests, badges } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  assert.deepEqual([requests.map((r) => r.url), badges.length], [[`${TOTALS}/v1/totals`], 0], "only the totals on load");
  await toBadge(cdp);
  await until(() => badges.length > 0);
  const [request] = badges;
  assert.equal(request.method, "GET");
  const names = Object.keys(request.headers).map((name) => name.toLowerCase());
  for (const name of ["authorization", "cookie"]) assert.ok(!names.includes(name), `no ${name} header`);
  await until(() => cdp.evaluate(`Boolean(document.querySelector("#totals .badge img")?.naturalWidth)`));
  assert.deepEqual(await cdp.evaluate(`[...document.querySelectorAll("#totals .badges img")].map((i) => [i.alt, i.crossOrigin, i.naturalWidth, i.getBoundingClientRect().height, i.closest("a").href])`),
    [["Net CI time saved in jwaldrip/stoop over the last 30 days", "anonymous", 180, 28, REPORT]]);
  assert.equal(await textOf(cdp, "#totals .badges figcaption"), "Stoop's own README carries this badge. It opens the run history for jwaldrip/stoop.");
  assert.doesNotMatch(await textOf(cdp, "#totals .badges"), /stoop local|sample|no reports yet/i, "no local badge and no gallery of states");
  assert.deepEqual([requests.length, badges.length], [1, 1], "asked for once");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a badge that cannot be loaded says so, and its caption still opens the report", async () => {
  // Refused, retired, and answered without the header that lets this site read it.
  for (const badge of [null, bare(410), { ...IMAGE, headers: { "content-type": "image/svg+xml" } }]) {
    const { cdp, problems } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))), { badge });
    await toBadge(cdp);
    await until(async () => (await textOf(cdp, '[data-live="badge"]')) === "The badge could not be loaded.");
    assert.equal(await cdp.evaluate(`document.querySelectorAll("#totals .badges img").length`), 0);
    assert.equal(await cdp.evaluate(`document.querySelector("#totals .badges figcaption a").href`), REPORT);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("without scripts the page asks for nothing", async () => {
  const { cdp, requests, badges } = await openHome(() => null, { scripts: false });
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1000, height: 20000, deviceScaleFactor: 1, mobile: false });
  assert.deepEqual([requests.length, badges.length], [0, 0], "not even the badge, with the whole page in view");
  cdp.close();
});

test("an offline copy, built with STOOP_SITE_COLLECTOR empty, asks for nothing and says so", async () => {
  assert.doesNotMatch(build(OFFLINE), /data-(?:collector|totals)/);
  const { cdp, problems, requests, badges, state } = await openHome(() => null, { clock: true });
  assert.equal(state, "off");
  await cdp.evaluate("testVisibility(true); testVisibility(false); testRefresh()");
  await toBadge(cdp);
  assert.equal(await textOf(cdp, '[data-live="badge"]'), "This copy of the site asks the collector for nothing, so it shows no badge.");
  assert.deepEqual([requests.length, badges.length], [0, 0], "no request to the collector");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "This copy of the site was built without a collector, so it asks for nothing and shows no numbers.\nThe published site reads the totals from the collector each time the page loads. How they are counted");
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"] a').getAttribute("href")`), "docs/privacy.html#totals");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});
