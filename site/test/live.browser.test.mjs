// The live totals and the badge lookup on the home page, in an isolated headless Chrome on the
// built site. Requests to the collector never leave the browser: the DevTools Fetch domain answers
// them from test/fixtures/collector. Those files are responses the collector's own code produced
// (collector/internal/totals, from reports accepted through its ingest path, with the clock at
// 2026-12-03T18:20:05Z), and every answer carries the collector's CORS header, so the page reads
// them as it would read https://metrics.stoop.build. Expected text is written out by hand, so a
// formatting change shows up here.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ensureBuilt, SITE, SITE_DIR } from "./support/build.mjs";
import { findChrome, launchChrome, newTarget, serveSite } from "./support/chrome.mjs";

const COLLECTOR = "https://metrics.stoop.build";
const FIXTURES = join(SITE, "test", "fixtures", "collector");
const fixture = (name) => readFileSync(join(FIXTURES, name), "utf8");
// The badge ID the badge fixtures were produced for.
const BADGE = "5ohw2r3fybbui5o2aowjbdjyvj";
const T = "\u2009";

const json = (body, status = 200) => ({ status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" }, body });
const bare = (status) => ({ status, headers: { "access-control-allow-origin": "*" }, body: "" });
const image = (body) => ({ status: 200, headers: { "content-type": "image/svg+xml" }, body });
const totalsAnswer = (reply) => (request) => (request.url === `${COLLECTOR}/v1/totals` ? reply : null);

let chrome;
let site;
before(async () => {
  ensureBuilt();
  chrome = await launchChrome(findChrome());
  site = await serveSite(SITE_DIR);
});
after(async () => {
  await site?.close();
  await chrome?.close();
});

// Opens the home page with the collector answered by `answer`, and waits for the totals to settle.
async function openHome(answer, { scripts = true } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  if (!scripts) await cdp.send("Emulation.setScriptExecutionDisabled", { value: true });
  const problems = cdp.trackProblems();
  const requests = await cdp.intercept(`${COLLECTOR}/*`, answer);
  const loaded = cdp.nextEvent("Page.loadEventFired");
  await cdp.send("Page.navigate", { url: `${site.origin}/index.html` });
  await loaded;
  const state = scripts ? await settled(cdp, '[data-live="totals"]', ["loading"]) : null;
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
const ledger = (cdp) => cdp.evaluate(`[...document.querySelectorAll('[data-live="totals"] tbody')].map((group) => ({
  heading: group.querySelector("th").textContent,
  rows: [...group.querySelectorAll("tr")].slice(1).map((row) => [...row.cells].map((cell) => cell.textContent)),
}))`);
const hasTable = (cdp) => cdp.evaluate(`Boolean(document.querySelector('[data-live="totals"] table'))`);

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
  assert.deepEqual(await ledger(cdp), [
    {
      heading: "Last 30 days, 4 Nov 2026 to 3 Dec 2026, UTC",
      rows: [
        [`219${T}h`, `Net time saved: 224${T}h saved by skips, less 4.3${T}h of stoop's own time.`],
        ["7,419", "Checks, in 933 jobs."],
        ["5,553", "Skipped, in 933 jobs. Each skip hashed its inputs first: 1,763,820 in all."],
        ["5", "Projects that reported on two or more of these days."],
      ],
    },
    {
      heading: "Since launch, 12 Nov 2026 to 3 Dec 2026, UTC",
      rows: [
        [`219${T}h`, `Net time saved: 224${T}h saved by skips, less 4.3${T}h of stoop's own time.`],
        ["7,419", "Checks, in 933 jobs, 5,553 of them skipped."],
      ],
    },
  ]);
  const text = await textOf(cdp, '[data-live="totals"]');
  assert.ok(text.endsWith("As of 3 Dec 2026, 18:20 UTC."), text);
  assert.doesNotMatch(text, /incomplete/);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a collector with nothing counted says so, with no numbers", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-empty.json"))));
  assert.equal(state, "empty");
  assert.equal(await textOf(cdp, '[data-live="totals"]'), "No reports counted yet.\nAs of 3 Dec 2026, 18:20 UTC.");
  assert.equal(await hasTable(cdp), false);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("since-launch totals with gaps are marked incomplete, with the day from which they hold", async () => {
  const { cdp, problems, state } = await openHome(totalsAnswer(json(fixture("totals-incomplete.json"))));
  assert.equal(state, "ready");
  const text = await textOf(cdp, '[data-live="totals"]');
  assert.ok(text.startsWith("No jobs counted in the last 30 days, 4 Nov 2026 to 3 Dec 2026, UTC."), text);
  assert.deepEqual(await ledger(cdp), [{
    heading: "Since launch, 1 Sep 2026 to 3 Dec 2026, UTC",
    rows: [
      [`1.0${T}h`, `Net time saved: 1.0${T}h saved by skips, less 2${T}min of stoop's own time.`],
      ["60", "Checks, in 10 jobs, 40 of them skipped."],
    ],
  }]);
  assert.ok(text.includes("The since-launch totals are incomplete: 3 days could not be verified, and 56 days are still being recovered. Days from 30 Oct 2026 on are complete."), text);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("small, negative and developer numbers keep their units and signs", async () => {
  // The populated response with the 30-day counters changed to cover the remaining formats. The
  // developer counters are the ones the collector's read contract test produces.
  const body = JSON.parse(fixture("totals-populated.json"));
  Object.assign(body.last_30_days, { saved_ms: 45_000, overhead_ms: 125_000, net_saved_ms: -80_000, skipped_unknown: 2 });
  body.last_30_days.developer = { checks: 3, skipped: 2, skipped_unknown: 0, saved_ms: 90_000, overhead_ms: 10_000, net_saved_ms: 80_000, largest_saved_ms: 90_000, longest_unchanged_s: 17, inputs_checked: 7 };
  const { cdp, problems, state } = await openHome(totalsAnswer(json(JSON.stringify(body))));
  assert.equal(state, "ready");
  const [last] = await ledger(cdp);
  assert.deepEqual(last.rows[0], [`\u22121${T}min`, `Net time saved: 45${T}s saved by skips, less 2${T}min of stoop's own time. Skips with no recorded duration count as no saving: 2 of them.`]);
  assert.deepEqual(last.rows.at(-1), [`1${T}min`, "Net time saved on developer machines, in 3 checks, 2 of them skipped."]);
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
    assert.equal(await hasTable(cdp), false);
    assert.equal(await cdp.evaluate(`document.querySelector('[data-live="totals"]').hasAttribute("aria-busy")`), false, "the region is no longer busy");
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// Enters a value in the badge form, submits it, and waits for the lookup to settle.
async function lookUp(cdp, value) {
  await cdp.evaluate(`(() => {
    const form = document.querySelector('form[data-live="badge"]');
    form.querySelector("input").value = ${JSON.stringify(value)};
    form.requestSubmit();
  })()`);
  const state = await settled(cdp, 'form[data-live="badge"]', ["idle", "loading"]);
  await cdp.evaluate(`(() => {
    const img = document.querySelector('form[data-live="badge"] img');
    return !img || img.complete ? true : new Promise((resolve) => { img.onload = img.onerror = () => resolve(true); });
  })()`);
  return state;
}

const badgeAnswer = (reply, svg) => (request) => {
  if (request.url === `${COLLECTOR}/v1/totals`) return json(fixture("totals-populated.json"));
  if (request.url.endsWith(".json")) return reply;
  if (request.url.endsWith(".svg")) return image(svg);
  return null;
};
const result = (cdp) => textOf(cdp, 'form[data-live="badge"] [data-live-result]');

test("a badge ID shows the collector's badge, its numbers and the Markdown to embed it", async () => {
  const { cdp, problems, requests } = await openHome(badgeAnswer(json(fixture("badge-populated.json")), fixture("badge-populated.svg")));
  assert.equal(await cdp.evaluate(`document.querySelector('form[data-live="badge"]').hidden`), false, "the script shows the form");
  assert.equal(await lookUp(cdp, `  ${BADGE.toUpperCase()} `), "ready");
  assert.deepEqual(requests.map((r) => r.url).slice(1), [`${COLLECTOR}/b/${BADGE}.json`, `${COLLECTOR}/b/${BADGE}.svg`]);
  const shown = await cdp.evaluate(`(() => { const img = document.querySelector('form[data-live="badge"] img'); return { src: img.src, width: img.naturalWidth, height: img.naturalHeight }; })()`);
  assert.deepEqual(shown, { src: `${COLLECTOR}/b/${BADGE}.svg`, width: 195, height: 20 });
  assert.equal(await result(cdp), [
    `Last 30 days, 4 Nov 2026 to 3 Dec 2026, UTC: 24.3${T}h net saved, from 816 checks in 102 jobs, 612 of them skipped.`,
    "As of 3 Dec 2026, 18:20 UTC.",
    "Markdown for a README:",
    `[![stoop](${COLLECTOR}/b/${BADGE}.svg)](https://stoop.build/)`,
  ].join("\n"));
  assert.deepEqual(problems, []);
  cdp.close();
});

test("an ID with no reports reads as none, and anything that is not an ID is refused before any request", async () => {
  const { cdp, problems, requests } = await openHome(badgeAnswer(json(fixture("badge-empty.json")), fixture("badge-empty.svg")));
  assert.equal(await lookUp(cdp, "not a badge id"), "invalid");
  assert.equal(await cdp.evaluate(`document.querySelector("#badge-id").getAttribute("aria-invalid")`), "true");
  assert.equal(await result(cdp), "That is not a badge ID. Check it against the format above.");
  assert.equal(requests.length, 1, "only the totals were requested");
  const none = "a".repeat(26);
  assert.equal(await lookUp(cdp, none), "empty");
  assert.equal(await cdp.evaluate(`document.querySelector("#badge-id").hasAttribute("aria-invalid")`), false);
  assert.ok((await result(cdp)).startsWith("No reports counted under this ID in the last 30 days. An ID that no project reports under reads the same way."));
  assert.equal(requests.at(-2).url, `${COLLECTOR}/b/${none}.json`);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a paused or unreachable collector, or a badge answer with an impossible date, shows no badge", async () => {
  const badgeWith = (change) => {
    const body = JSON.parse(fixture("badge-populated.json"));
    change(body);
    return json(JSON.stringify(body));
  };
  const unreadable = "The collector's answer could not be read, so the badge cannot be shown.";
  for (const [reply, expected, message] of [
    [bare(410), "paused", "Reading is paused on the collector, so the badge cannot be shown."],
    [null, "unavailable", "The collector could not be reached, so the badge cannot be shown."],
    [badgeWith((b) => { b.last_30_days.to = "2026-13-01"; }), "unavailable", unreadable],
    [badgeWith((b) => { b.last_30_days.from = "2026-11-31"; }), "unavailable", unreadable],
    [badgeWith((b) => { b.as_of = "2026-12-32T18:20:05Z"; }), "unavailable", unreadable],
  ]) {
    const { cdp, problems } = await openHome(badgeAnswer(reply, fixture("badge-populated.svg")));
    assert.equal(await lookUp(cdp, BADGE), expected, message);
    assert.equal(await result(cdp), message);
    assert.equal(await cdp.evaluate(`document.querySelectorAll('form[data-live="badge"] img').length`), 0);
    assert.equal(await cdp.evaluate(`document.querySelector('form[data-live="badge"] button').disabled`), false, "the button works again");
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("without scripts the page asks for none of it and keeps the lookup hidden", async () => {
  const { cdp, requests } = await openHome(() => null, { scripts: false });
  assert.equal(requests.length, 0);
  assert.equal(await cdp.evaluate(`document.querySelector('form[data-live="badge"]').hidden`), true);
  cdp.close();
});
