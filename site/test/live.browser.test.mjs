// The live totals on the home page, in an isolated headless Chrome on the built site.
//
// The published build names no collector, because public reads are switched off: the page must
// then ask for nothing and say so. The other tests build the site with STOOP_SITE_COLLECTOR set,
// and requests to the collector never leave the browser: the DevTools Fetch domain answers them
// from test/fixtures/collector. Those files are responses the collector's own code produced
// (collector/internal/totals, from reports accepted through its ingest path, with the clock at
// 2026-12-03T18:20:05Z), and every answer carries the collector's CORS header, so the page reads
// them as it would read https://metrics.stoop.build. Expected text is written out by hand, so a
// formatting change shows up here. The last test rebuilds the published site.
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

const build = (env) => {
  const result = spawnSync(process.execPath, [join(SITE, "build.mjs")], { encoding: "utf8", env: { ...process.env, ...env } });
  if (result.status !== 0) throw new Error(`site/build.mjs failed:\n${result.stdout}${result.stderr}`);
};

const json = (body, status = 200) => ({ status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" }, body });
const bare = (status) => ({ status, headers: { "access-control-allow-origin": "*" }, body: "" });
const totalsAnswer = (reply) => (request) => (request.url === `${COLLECTOR}/v1/totals` ? reply : null);
// Leaves the totals request pending, so the page stays in its loading state.
const held = (request) => (request.url === `${COLLECTOR}/v1/totals` ? undefined : null);

let chrome;
let site;
before(async () => {
  build({ STOOP_SITE_COLLECTOR: COLLECTOR });
  chrome = await launchChrome(findChrome());
  site = await serveSite(SITE_DIR);
});
after(async () => {
  await site?.close();
  await chrome?.close();
  build({ STOOP_SITE_COLLECTOR: "" });
});

// Opens the home page with the collector answered by `answer`, and waits for the totals to settle
// unless `settle` is false.
async function openHome(answer, { scripts = true, settle = true } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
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
// What one period shows: the rate line and the ledger rows as [label, value, why].
const period = (cdp, name) => cdp.evaluate(`(() => {
  const view = document.querySelector('[data-live="totals"] .view[data-period="${name}"]');
  if (!view) return null;
  return {
    hidden: view.hidden,
    rate: view.querySelector(".rate")?.textContent ?? null,
    of: view.querySelector(".rate-of")?.textContent ?? null,
    key: view.querySelector(".split-key")?.textContent ?? null,
    rows: [...view.querySelectorAll(".ledger > div")].map((row) => [row.querySelector("dt").textContent, row.querySelector("dd").textContent, row.querySelector(".why")?.textContent ?? ""]),
    note: view.querySelector(".note")?.textContent ?? null,
    state: view.querySelector(".live-state")?.textContent ?? null,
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

test("the section says the numbers are self-reported, and the page offers no badge to embed", async () => {
  const { cdp, problems } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  const intro = await textOf(cdp, "#totals .head");
  assert.match(intro, /It does not check the numbers in it, which the job counts itself and could exaggerate\./);
  assert.match(await textOf(cdp, "#totals .badges"), /Badge routes are switched off, so there is no badge to embed yet\./);
  assert.match(await textOf(cdp, "#totals .badges figcaption"), /not any project's numbers/);
  assert.equal(await cdp.evaluate(`document.querySelectorAll("main form, main input").length`), 0);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the totals are read once with a plain GET, and every number shown comes from the response", async () => {
  const { cdp, problems, requests, state } = await openHome(totalsAnswer(json(fixture("totals-populated.json"))));
  assert.equal(state, "ready");
  assert.equal(requests.length, 1, "one request per page load");
  const [request] = requests;
  assert.equal(request.method, "GET");
  assert.equal(request.url, `${COLLECTOR}/v1/totals`, "no query string, so nothing busts the cache");
  const names = Object.keys(request.headers).map((name) => name.toLowerCase());
  for (const name of ["authorization", "cookie", "content-type"]) assert.ok(!names.includes(name), `no ${name} header`);
  assert.deepEqual(names.filter((name) => name.startsWith("x-")), [], "no custom headers");
  assert.deepEqual(await period(cdp, "last_30_days"), {
    hidden: false,
    rate: "74.8%",
    of: "of 7,419 checks skipped: 5,553 skips in 933 jobs, 4 Nov 2026 to 3 Dec 2026, UTC.",
    key: "5,553 skipped1,866 ran",
    rows: [
      ["Net time saved", `219${T}h`, `224${T}h saved by skips, less 4.3${T}h of stoop's own time.`],
      ["Repositories", "5", "That reported on two or more of these days."],
      ["Inputs checked", "1,763,820", "A skip compares its recorded inputs before the command runs."],
      ["Largest single skip", `3${T}min`, "The most time one skipped command saved."],
      ["Longest unchanged", `22.0${T}h`, "The age of the oldest proof a skip used."],
    ],
    note: null,
    state: null,
  });
  const since = await period(cdp, "since_launch");
  assert.equal(since.hidden, true);
  assert.equal(since.of, "of 7,419 checks skipped: 5,553 skips in 933 jobs, 12 Nov 2026 to 3 Dec 2026, UTC.");
  assert.equal(since.rows.length, 4, "no repository count for since launch");
  const text = await textOf(cdp, '[data-live="totals"]');
  assert.ok(text.endsWith("As of 3 Dec 2026, 18:20 UTC."), text);
  assert.doesNotMatch(text, /incomplete/);
  assert.equal(await textOf(cdp, '[data-live="tick"]'), "5,553 checks skipped in the last 30 days by 5 repositories that report. See the totals");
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
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "No reports counted yet.\nAs of 3 Dec 2026, 18:20 UTC.");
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
  assert.equal(since.rate, "66.6%", "rounded down, never up");
  assert.equal(since.of, "of 60 checks skipped: 40 skips in 10 jobs, 1 Sep 2026 to 3 Dec 2026, UTC.");
  assert.deepEqual(since.rows[0], ["Net time saved", `1.0${T}h`, `1.0${T}h saved by skips, less 2${T}min of stoop's own time.`]);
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
  assert.deepEqual(last.rows[0], ["Net time saved", `\u22121${T}min`, `45${T}s saved by skips, less 2${T}min of stoop's own time. Skips with no recorded duration count as no saving: 2 of them.`]);
  assert.doesNotMatch(await textOf(cdp, '[data-live="totals"]'), /developer/i);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a paused, failing or unreachable collector, or an answer of the wrong shape, shows no numbers", async () => {
  const populated = fixture("totals-populated.json");
  const altered = (change) => {
    const body = JSON.parse(populated);
    change(body);
    return json(JSON.stringify(body));
  };
  const unreadable = "The collector's answer could not be read, so the totals cannot be shown.";
  const cases = [
    ["paused", bare(410), "Reading is paused on the collector, so the totals cannot be shown."],
    ["unavailable", bare(429), "The collector is busy, so the totals cannot be shown. Try again in a minute."],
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

test("without scripts the page asks for nothing", async () => {
  const { cdp, requests } = await openHome(() => null, { scripts: false });
  assert.equal(requests.length, 0);
  cdp.close();
});

test("the published build names no collector: the page asks for nothing and says the totals are off", async () => {
  build({ STOOP_SITE_COLLECTOR: "" });
  assert.doesNotMatch(readFileSync(join(SITE_DIR, "index.html"), "utf8"), /data-collector/);
  const { cdp, problems, requests, state } = await openHome(() => null);
  assert.equal(state, "off");
  assert.equal(requests.length, 0, "no request to the collector");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "Public totals are switched off on the collector for now, so this page asks it for nothing and shows no numbers.\nThey appear here once reads are switched on. Where that stands");
  assert.equal(await numbersShown(cdp), false);
  assert.equal(await cdp.evaluate(`document.querySelector('[data-live="tick"]').hidden`), true);
  assert.deepEqual(problems, []);
  cdp.close();
});
