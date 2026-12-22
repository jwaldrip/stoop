// The `stoop report ci` page in an isolated headless Chrome. The template is rendered the way the
// CLI renders it, from small invented fixtures, and the browser is handed the page from inside
// itself: every other request is refused and recorded, so a load from the network fails the test.
// Each control is exercised and its rows are compared, as exact sets, with sets computed here
// from the fixture rather than read back from the page.
//
// The last test here is of the hosted page for a repository with no report to show: its script, which
// reads the repository's public runs from GitHub.
import { test, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { findChrome, launchChrome, newTarget } from "./support/chrome.mjs";
import { COMPARE_PAIRS, HOSTILE, HOSTILE_FAMILY, PRICED, REPLAY, REPO, TEMPLATE, classRow, comparedReport, comparisonReport, costOf, historicalReport, key, missingReport, pricedReport, publicReport, renderReport, replayReport, savingsReport, singleReport, zeroReport } from "./support/report.mjs";

const PAGE = "http://report.invalid/report.html";
const DESKTOP = { width: 1440, height: 900, mobile: false };
const LAPTOP = { width: 1100, height: 800, mobile: false };
const MOBILE = { width: 390, height: 844, mobile: true };
const NARROW = { width: 320, height: 700, mobile: true };
// The sizes a link preview is taken at: 600 by 315 CSS pixels, and a reader that draws the same
// 600 by 315 device pixels at twice the density, which leaves a 300 by 157 CSS viewport.
const PREVIEW = { width: 600, height: 315, mobile: false, scale: 2 };
const PREVIEW_SMALL = { width: 300, height: 157, mobile: false, scale: 2 };
// The only addresses outside GitHub Actions a report may link to: where the runner prices are published.
const PRICE_LISTS = ["https://docs.github.com/en/billing/reference/actions-runner-pricing", "https://namespace.so/pricing#shape-unit-minutes"];
// A report with one of its runs changed in place.
const withRun = (report, i, change) => { change(report.runs[i]); return report; };
// Every [data-metric] marker in the page, keyed metric:run, with the value, jobs and of it carries.
const markers = (cdp) => run(cdp, () => Object.fromEntries([...document.querySelectorAll("[data-metric]")]
  .filter((e) => e.dataset.metric !== "cost")
  .map((e) => [`${e.dataset.metric}:${e.dataset.run ?? "-"}`, Object.fromEntries(["value", "jobs", "of"].filter((k) => k in e.dataset).map((k) => [k, e.dataset[k]]))])));
// Every bar row of the time charts under a selector: its run, kind and value, its fill's share of the
// chart's width, whether its track is dashed for a missing figure, and the value it prints.
const chartRows = (cdp, selector) => run(cdp, (s) => [...document.querySelectorAll(`${s} g.tc-r`)].map((g) => {
  const width = g.ownerSVGElement.getBoundingClientRect().width;
  const fill = g.querySelector(".tc-f");
  return {
    run: g.dataset.run, kind: g.dataset.kind, value: g.dataset.value,
    ratio: fill ? Math.round((fill.getBoundingClientRect().width / width) * 1000) / 1000 : 0,
    dashed: g.querySelector(".tc-t").classList.contains("unk"),
    text: g.querySelector(".tc-v").textContent,
  };
}), selector);

let chrome;
before(async () => { chrome = await launchChrome(findChrome()); });
afterEach(() => chrome?.closePages());
after(async () => { await chrome?.close(); });

async function open(html, view = DESKTOP, { dark = false } = {}) {
  const cdp = await newTarget(chrome);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Log.enable");
  const problems = cdp.trackProblems();
  const logged = [];
  cdp.listeners.push((message) => {
    if (message.method === "Log.entryAdded" && ["error", "warning"].includes(message.params.entry.level)) logged.push(message.params.entry.text);
    if (message.method === "Runtime.consoleAPICalled" && ["error", "warning"].includes(message.params.type)) logged.push(message.params.args.map((a) => a.value).join(" "));
  });
  const requests = await cdp.intercept("*", (request) => (request.url === PAGE ? { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: html } : null));
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: view.width, height: view.height, deviceScaleFactor: view.scale ?? 1, mobile: view.mobile });
  await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: dark ? "dark" : "light" }, { name: "prefers-reduced-motion", value: "reduce" }] });
  const loaded = cdp.nextEvent("Page.loadEventFired");
  await cdp.send("Page.navigate", { url: PAGE });
  await loaded;
  await settle(cdp);
  return { cdp, problems, logged, requests };
}

// Runs fn in the page with JSON arguments and returns its result.
const run = (cdp, fn, ...args) => cdp.evaluate(`(${fn})(${args.map((a) => JSON.stringify(a)).join(", ")})`);
const settle = (cdp) => cdp.evaluate("document.fonts.ready.then(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))");
async function click(cdp, selector) {
  await run(cdp, (s) => { const el = document.querySelector(s); if (!el) throw new Error(`nothing matches ${s}`); el.click(); }, selector);
  await settle(cdp);
}
// A pointer click at the element's centre. It fails when something else covers that point.
async function press(cdp, selector) {
  const point = await run(cdp, (s) => {
    const el = document.querySelector(s);
    if (!el) throw new Error(`nothing matches ${s}`);
    el.scrollIntoView({ block: "center", inline: "center" });
    const r = el.getBoundingClientRect();
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    const top = document.elementFromPoint(x, y);
    return { x, y, hit: top === el || el.contains(top) };
  }, selector);
  assert.ok(point.hit, `${selector} is covered at its centre`);
  for (const type of ["mousePressed", "mouseReleased"]) await cdp.send("Input.dispatchMouseEvent", { type, x: point.x, y: point.y, button: "left", clickCount: 1 });
  await settle(cdp);
}
async function search(cdp, text) {
  await run(cdp, (t) => { const q = document.getElementById("q"); q.value = t; q.dispatchEvent(new Event("input", { bubbles: true })); }, text);
  await new Promise((r) => setTimeout(r, 200));
  await settle(cdp);
}
const rowSet = (cdp, selector, fields) => run(cdp, (s, f) => [...document.querySelectorAll(s)].map((r) => f.map((k) => r.dataset[k]).join(" ")).sort(), selector, fields);
const ledgerCount = (cdp, id) => run(cdp, (i) => document.querySelector(`[data-filter="${i}"] .n`).textContent, id);
// The time-saved reading notes: closed behind their visible summary until opened, then read whole.
const heroNotes = (cdp) => run(cdp, () => {
  const box = document.querySelector("#score .hero details.def-box");
  const closed = !box.open && !box.querySelector(".how-in").checkVisibility();
  const summary = box.querySelector("summary").checkVisibility();
  box.open = true;
  return { closed, summary, text: box.querySelector(".how-in").innerText };
});
const pairs = (list) => list.map(([job, n]) => `${job} ${key(n)}`).sort();
const commandsOf = (report, index, pred) => report.runs[index].jobs.flatMap((j) => j.commands.filter((c) => pred(c, j)).map((c) => `${j.id} ${c.key}`)).sort();

test("the template carries each token once and writes no markup from data", () => {
  const source = readFileSync(TEMPLATE, "utf8");
  assert.deepEqual(source.match(/__STOOP_[A-Z]*__/g).sort(), ["__STOOP_DATA__", "__STOOP_ICON__", "__STOOP_LOGO__", "__STOOP_MONO__", "__STOOP_PHOTO__", "__STOOP_SANS__"]);
  assert.equal(source.split("__STOOP_").length - 1, 6, "no other __STOOP_ text, which the CLI would read as a token");
  assert.match(source, /<div id="stoop-data" hidden>__STOOP_DATA__<\/div>/);
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
  assert.doesNotMatch(source, /[\u2013\u2014]/, "no en or em dash");
  const addresses = new Set(source.match(/https?:\/\/[^\s"'`)<\\]+/g));
  for (const address of addresses) assert.ok(address.startsWith("https://github.com/") || address === "http://www.w3.org/2000/svg" || PRICE_LISTS.includes(address), address);
  const { used } = renderReport(singleReport());
  assert.deepEqual(used.sort(), ["DATA", "ICON", "LOGO", "MONO", "PHOTO", "SANS"]);
});

test("the tab icon is stoop's own 32 by 32 PNG, carried whole in the file and asked of nobody", async () => {
  const { cdp, problems, logged, requests } = await open(renderReport(publicReport()).html);
  // Decoded by the page itself, so its content policy has allowed the image.
  const { href, ...icon } = await cdp.evaluate(`(async () => {
    const [link, ...others] = document.querySelectorAll("link");
    const img = new Image();
    img.src = link.href;
    await img.decode();
    return { href: link.href, rel: link.rel, type: link.type, sizes: link.sizes.value, others: others.length, width: img.naturalWidth, height: img.naturalHeight };
  })()`);
  assert.deepEqual(icon, { rel: "icon", type: "image/png", sizes: "32x32", others: 0, width: 32, height: 32 });
  const [head, body] = href.split(",");
  assert.equal(head, "data:image/png;base64");
  assert.ok(Buffer.from(body, "base64").equals(readFileSync(new URL("../../assets/favicon-32.png", import.meta.url))), "the bytes are assets/favicon-32.png");
  assert.deepEqual(requests.map((r) => r.url), [PAGE], "the page asked for nothing but itself");
  assert.deepEqual([problems, logged], [[], []]);
  cdp.close();
});

test("a reader that loads embedded scripts as blobs preserves the report and its filters", async () => {
  const { html } = renderReport(comparisonReport());
  const wrapped = html.replace(/<script>([\s\S]*?)<\/script>/, (_, code) => `<script>
    const tag = document.createElement('script');
    tag.src = URL.createObjectURL(new Blob([${JSON.stringify(code)}], {type:'text/javascript'}));
    document.body.append(tag);
  </script>`);
  assert.notEqual(wrapped, html);
  const { cdp, problems } = await open(wrapped);
  await press(cdp, '.runswitch button[data-run="1"]');
  await click(cdp, '[data-filter="skip"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]),
    commandsOf(comparisonReport(), 1, (c) => c.decision === "skip"));
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a single run loads nothing, keeps hostile text as text and links only to this repository's Actions and the published prices", async () => {
  const { cdp, problems, logged, requests } = await open(renderReport(singleReport()).html);
  assert.deepEqual(problems, []);
  assert.deepEqual(logged, []);
  assert.deepEqual(requests.map((r) => r.url), [PAGE], "the page asked for nothing but itself");
  const page = await run(cdp, (hostile) => ({
    ready: document.documentElement.dataset.ready,
    pwned: window.__pwned ?? null,
    images: [...document.images].map((i) => i.src.slice(0, 22)),
    hostileText: document.body.textContent.includes(hostile),
    fonts: [...document.fonts].map((f) => `${f.family}:${f.status}`).sort(),
    sans600: document.fonts.check('600 16px "IBM Plex Sans"'),
    title: document.title,
  }), HOSTILE);
  assert.equal(page.ready, "true");
  assert.equal(page.pwned, null, "the hostile job name ran no script");
  assert.deepEqual(page.images, ["data:image/webp;base64", "data:image/webp;base64"], "the photograph, in the cover and the masthead, is the only image");
  assert.ok(page.hostileText, "the hostile job name is shown as text");
  assert.deepEqual(page.fonts, ["IBM Plex Mono:loaded", "IBM Plex Sans:loaded"]);
  assert.ok(page.sans600);
  assert.match(page.title, /example\/ci-sample/);

  await click(cdp, '[data-plan="all"]');
  const hrefs = await run(cdp, () => [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href")));
  const allowed = new RegExp(`^https://github\\.com/${REPO}/actions/runs/[1-9]\\d*(/attempts/[1-9]\\d*|/job/[1-9]\\d*)$`);
  assert.deepEqual(hrefs.filter((href) => !href.startsWith("#") && !allowed.test(href)), PRICE_LISTS, "nothing else leaves the report");
  for (const href of [
    `https://github.com/${REPO}/actions/runs/9100000002/attempts/1`,
    `https://github.com/${REPO}/actions/runs/9100000002/job/109`,
    `https://github.com/${REPO}/actions/runs/9100000001/job/9200000005`,
    `https://github.com/${REPO}/actions/runs/9100000001/job/9200000004`,
  ]) assert.ok(hrefs.includes(href), `missing ${href}`);
  const rejected = await run(cdp, () => [...document.querySelectorAll("tr.planrow")].filter((r) => r.textContent.includes("Rejected")).map((r) => r.dataset.key).sort());
  assert.deepEqual(rejected, ["leg-6", "leg-e", "leg-r"], "evidence outside this repository's Actions jobs is refused, raw log addresses included");
  const external = await run(cdp, () => [...document.querySelectorAll("a")].filter((a) => a.target !== "_blank" && !a.getAttribute("href").startsWith("#")).length);
  assert.equal(external, 0, "links open apart from the report");

  const tiles = await run(cdp, () => [...document.querySelectorAll("#score .tile")].map((t) => ({
    q: t.querySelector("h3").textContent,
    states: [...t.querySelectorAll(".trow .ev")].map((e) => e.dataset.state),
  })));
  assert.deepEqual(tiles.map((t) => t.q), ["Did proof reuse work?", "What actually ran?", "Did the planner avoid runner starts?", "Why did work rerun?"]);
  assert.deepEqual(tiles.map((t) => t.states[0]), ["partial", "partial", "partial", "observed"], "coverage gaps and a planner conflict keep the evidence partial");
  // This file predates savings records, so time saved comes from job totals alone: ten of the
  // thirteen finished jobs that use stoop carry saved_ms, 5,300 + 900 + 61,000 ms, and planner time
  // and the shadow projection are not in it. Command time that ran is 812 + 45,000 + 30,000 +
  // 28,000 + 61,000 + 400,000 ms, so the share skipped is 67,200 / (67,200 + 564,812). Runner time
  // adds the 14 started jobs; the three that skipped every tracked command took 54 + 70 + 20 s.
  assert.deepEqual(await markers(cdp), {
    // Nor does it count job outcomes: not recorded, and never five zeros.
    "job-outcomes:0": { value: "not-recorded" },
    "saved-ms:0": { value: "67200", jobs: "10", of: "13" },
    "planner-ms:0": { value: "not-in-report" },
    "post-launch-ms:0": { value: "67200" },
    "share:0": { value: "0.1063" },
    // No shadow planner and no projection: no empty shadow row is drawn.
    // A file from before stoop priced runner time reads as not priced, never as free.
    "cost-usd-micros:0": { value: "not-in-report" },
    "unpriced-ms:0": { value: "not-in-report" },
    // Its older time saved has no Full and Ran pairs, so no electricity or emissions are claimed from it.
    "worth-saved-ms:0": { value: "no-estimate" },
    "skipped:0": { value: "7", of: "19" },
    "runner-s:0": { value: "2947", jobs: "14", of: "14" },
    "omitted:0": { value: "3" },
    "all-skipped-jobs:0": { value: "3" },
    "all-skipped-runner-s:0": { value: "144", jobs: "3", of: "3" },
    "reran:0": { value: "10" },
  });
  const hero = await run(cdp, () => {
    const n = document.querySelector('#score .hero-num[data-metric="saved-ms"]');
    const d = n.querySelector(".big data");
    return { state: n.querySelector(".ev").dataset.state, qual: n.querySelector(".big .qual")?.textContent, shown: d.querySelector('[aria-hidden="true"]').textContent, title: d.title, value: d.value, sr: d.querySelector(".sr").textContent, cov: n.querySelector(".cov").textContent, planner: n.querySelector('[data-metric="planner-ms"]').textContent };
  });
  assert.deepEqual(hero, { state: "partial", qual: "at least", shown: "1 m 07 s", title: "67,200 ms", value: "67200", sr: "1 m 07 s, 67,200 ms", cov: "From 10 of 13 finished jobs that use stoop; 3 carry no figure.", planner: "Jobs not launched: not in this report" });
  const text = await run(cdp, () => document.body.innerText);
  assert.doesNotMatch(text, /all clear|all good|no issues/i);
  assert.doesNotMatch(text, /speed ?up|faster|saved you|net sav/i);
  assert.match(text, /Elapsed, run start to finish/);
  assert.match(text, /Runner time, the sum of 14 job durations/);
  const notes = await heroNotes(cdp);
  assert.ok(notes.closed && notes.summary, "the reading notes wait behind a visible summary");
  assert.match(notes.text, /not wall-clock time, and they do not include runner start-up/);
  assert.match(notes.text, /This run was collected before stoop recorded planner time/);
  cdp.close();
});

test("a link preview's first screen shows the brand and nothing from the run, and the report scrolls on below it", async () => {
  const sizes = [[PREVIEW, ["CI report", "What ran, what stooped, and why.", "Scroll for the report"]], [PREVIEW_SMALL, ["CI report"]]];
  for (const [make, [view, expected]] of [singleReport, comparisonReport, missingReport, zeroReport, savingsReport].flatMap((m) => sizes.map((s) => [m, s]))) {
    const report = make();
    const { cdp, problems } = await open(renderReport(report).html, view);
    const label = `${make.name} at ${view.width}x${view.height}`;
    const shot = await run(cdp, (secrets) => {
      const vh = innerHeight;
      const cover = document.getElementById("cover").getBoundingClientRect();
      const seen = [];
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        if (!n.textContent.trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(n);
        const shown = [...range.getClientRects()].some((r) => r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < innerWidth);
        if (shown && getComputedStyle(n.parentElement).visibility !== "hidden") seen.push({ text: n.textContent.trim(), inCover: Boolean(n.parentElement.closest("#cover")) });
      }
      const title = document.querySelector(".cover-title");
      const t = title.getBoundingClientRect();
      return {
        cover: [Math.round(cover.top), Math.round(cover.bottom)],
        title: t.left >= 0 && t.top >= 0 && t.right <= innerWidth && t.bottom <= vh && title.scrollWidth <= title.clientWidth + 1,
        wide: document.documentElement.scrollWidth,
        vh,
        seen,
        leaked: seen.filter((s) => secrets.some((x) => s.text.includes(x))).map((s) => s.text),
        tall: document.documentElement.scrollHeight,
      };
    }, [report.repo, ...report.runs.map((r) => String(r.id)), ...report.runs.flatMap((r) => r.jobs.map((j) => j.name))]);
    assert.deepEqual(shot.cover, [0, view.height], `${label}: the cover fills the first screen`);
    assert.ok(shot.title, `${label}: the whole title is inside the first screen`);
    assert.equal(shot.wide, view.width, `${label}: nothing scrolls sideways`);
    assert.deepEqual(shot.seen.filter((s) => !s.inCover), [], `${label}: only the cover's text is on the first screen`);
    assert.deepEqual(shot.seen.map((s) => s.text), expected);
    assert.deepEqual(shot.leaked, []);
    await run(cdp, () => window.scrollTo(0, innerHeight));
    await settle(cdp);
    const below = await run(cdp, () => {
      const bar = document.getElementById("bar").getBoundingClientRect();
      const repo = document.querySelector("h1.repo").getBoundingClientRect();
      return { bar: Math.round(bar.top), repoTop: Math.round(repo.top), repoText: document.querySelector("h1.repo").textContent };
    });
    assert.equal(below.bar, 0, `${label}: past the cover, the bar sticks to the top`);
    assert.ok(below.repoTop > 0 && below.repoTop < view.height * 1.5, `${label}: the report starts right below the cover`);
    assert.equal(below.repoText, report.repo);
    assert.ok(shot.tall > view.height * 4, `${label}: the whole report follows`);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("the scorecard shows time saved for both runs, with coverage, on one shared scale", async () => {
  const { cdp, problems } = await open(renderReport(comparisonReport()).html);
  const m = await markers(cdp);
  assert.deepEqual([m["saved-ms:0"], m["saved-ms:1"]], [{ value: "67200", jobs: "10", of: "13" }, { value: "157740", jobs: "12", of: "12" }]);
  assert.deepEqual([m["skipped:0"].value, m["skipped:1"].value, m["skipped:1"].of], ["7", "13", "17"]);
  assert.deepEqual([m["all-skipped-jobs:0"].value, m["all-skipped-jobs:1"].value], ["3", "7"]);
  assert.equal(m["later:-"].value, "5");
  const states = await run(cdp, () => [...document.querySelectorAll("#score .hero-num .ev")].map((e) => e.dataset.state));
  assert.deepEqual(states, ["partial", "observed"]);
  // Both runs' charts share one scale: 564,812 ms of commands ran in the PR run. Neither file
  // carries planner time or a projection, so those rows read as missing rather than zero. Only the
  // Queue run had a shadow planner, so only it draws the projection row.
  const bars = await chartRows(cdp, "#score .tc");
  assert.deepEqual(bars.map((b) => `${b.run} ${b.kind} ${b.value}`), [
    "0 ran 564812", "0 post 67200", "0 planner unknown",
    "1 ran 61740", "1 post 157740", "1 planner unknown", "1 projected unknown",
  ]);
  for (const b of bars.filter((x) => x.value !== "unknown")) assert.ok(Math.abs(b.ratio - Number(b.value) / 564812) < 0.006, `bar for ${b.value} ms is drawn to scale (${b.ratio})`);
  assert.deepEqual(bars.filter((x) => x.value === "unknown").map((b) => [b.ratio, b.dashed, b.text]), Array(3).fill([0, true, "not in this report"]));
  const shown = await run(cdp, () => [...document.querySelectorAll("#score .hero-num .big data")].map((d) => d.querySelector('[aria-hidden="true"]').textContent));
  assert.deepEqual(shown, ["1 m 07 s", "2 m 38 s"]);
  assert.deepEqual([m["planner-ms:0"].value, m["planner-ms:1"].value, m["projected-ms:1"].value], Array(3).fill("not-in-report"));
  assert.equal(m["projected-ms:0"], undefined);
  assert.match((await heroNotes(cdp)).text, /Both runs were collected before stoop recorded planner time/);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a genuine zero reads as zero, and a missing figure reads as unknown", async () => {
  const zero = await open(renderReport(zeroReport()).html);
  const z = await run(zero.cdp, () => {
    const n = document.querySelector('#score .hero-num[data-metric="saved-ms"]');
    return { value: n.dataset.value, text: n.querySelector(".big").textContent, state: n.querySelector(".ev").dataset.state, qual: Boolean(n.querySelector(".qual")) };
  });
  assert.deepEqual(z, { value: "0", text: "0 s0 s, 0 ms", state: "not", qual: false });
  assert.deepEqual(zero.problems, []);
  zero.cdp.close();
  const missing = await open(renderReport(missingReport()).html);
  const x = await run(missing.cdp, () => {
    const n = document.querySelector('#score .hero-num[data-metric="saved-ms"]');
    return {
      value: n.dataset.value, text: n.querySelector(".big").textContent, state: n.querySelector(".ev").dataset.state, cov: n.querySelector(".cov").textContent,
      tracks: [...document.querySelectorAll("#score .tc .tc-t")].map((t) => t.classList.contains("unk")),
      fills: document.querySelectorAll("#score .tc .tc-f").length,
    };
  });
  assert.deepEqual(x, { value: "unknown", text: "Unknown", state: "none", cov: "From 0 of 3 finished jobs that use stoop; 3 carry no figure.", tracks: [true, true, true], fills: 0 });
  assert.deepEqual(missing.problems, []);
  missing.cdp.close();
});

test("the time-saved charts drill down to the jobs they count", async () => {
  const { cdp, problems } = await open(renderReport(comparisonReport()).html);
  const order = await run(cdp, () => [...document.querySelectorAll("#savings .ft-btn")].map((b) => b.dataset.family));
  assert.deepEqual(order.slice(0, 3), ["test", "build", "lint"], "workflow jobs with the most estimated time saved come first");
  const test = await run(cdp, () => [...document.querySelectorAll('#savings .ft-row[data-family="test"] .ft-saved g.fl')].map((g) => [g.dataset.run, g.dataset.kind, g.dataset.value, g.textContent]));
  // test (4/6) carries no totals in the PR run, so that run's time saved is a floor and its ran time leaves it out.
  assert.deepEqual(test, [["0", "saved", "61000", "\u2265 1 m 01 s"], ["0", "ran", "58000", "58 s"], ["1", "saved", "111900", "1 m 52 s"], ["1", "ran", "1800", "1.8 s"]]);
  await press(cdp, '#savings .ft-btn[data-family="test"]');
  assert.equal(await run(cdp, () => document.getElementById("sort").value), "saved");
  assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#rows tr.jobrow")].map((r) => r.dataset.job)), ["105", "106", "107", "108"], "its jobs, most time saved first, unknown last");
  assert.equal(await run(cdp, () => document.querySelector('#savings .ft-btn[data-family="test"]').getAttribute("aria-pressed")), "true");
  await click(cdp, '#fampanel .go:last-child');
  await press(cdp, '#savings .gb-outcome button[data-run="1"][data-cat="all-skipped"]');
  assert.equal(await run(cdp, () => document.querySelector('.runswitch button[aria-pressed="true"]').dataset.run), "1");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["202", "203", "205", "207", "208", "209", "212"]);
  await press(cdp, '#savings .gb-cost button[data-run="0"]');
  assert.equal(await run(cdp, () => document.querySelector('.runswitch button[aria-pressed="true"]').dataset.run), "0");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["102", "105", "115"]);
  await click(cdp, '#score .gb-reasons button[data-run="1"][data-reason="changed-env"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), pairs([[206, 10]]));
  const before = await run(cdp, () => document.querySelectorAll("#savings .ft-btn").length);
  await click(cdp, "#famall");
  const after = await run(cdp, () => document.querySelectorAll("#savings .ft-btn").length);
  assert.deepEqual([before, after], [10, 13]);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a savings record splits time saved, keeps the shadow projection apart and never adds them up", async () => {
  const { cdp, problems } = await open(renderReport(savingsReport()).html);
  const m = await markers(cdp);
  const pick = (names) => Object.fromEntries(names.flatMap((n) => [0, 1].map((i) => [`${n}:${i}`, m[`${n}:${i}`]])));
  assert.deepEqual(pick(["saved-ms", "planner-ms", "post-launch-ms", "projected-ms", "unknown", "unverified", "conflicts", "overlap"]), {
    "saved-ms:0": { value: "119200" }, "saved-ms:1": { value: "157740" },
    "planner-ms:0": { value: "52000" }, "planner-ms:1": { value: "0" },
    "post-launch-ms:0": { value: "67200" }, "post-launch-ms:1": { value: "157740" },
    // The PR run's planner was active with nothing projected: no empty shadow row for it.
    "projected-ms:0": undefined, "projected-ms:1": { value: "61000" },
    "unknown:0": { value: "1" }, "unknown:1": { value: "0" },
    "unverified:0": { value: "2" }, "unverified:1": { value: "1" },
    "conflicts:0": { value: "1" }, "conflicts:1": { value: "0" },
    "overlap:0": undefined, "overlap:1": { value: "1" },
  });
  const would = await run(cdp, () => [...document.querySelectorAll("#score .would-n")].map((p) => p.textContent));
  assert.deepEqual(would, [
    "1 command the planner would have left out also stooped inside its job, so it counts once, inside jobs. Never added to time saved.",
  ]);
  // "At least" only where a figure is unknown: the PR run has one unknown; its planner was active,
  // so the unknown can touch its planner and inside-jobs figures but not a shadow projection.
  const cols = await run(cdp, () => [...document.querySelectorAll("#score .hero-num")].map((n) => ({
    big: n.querySelector(".big").textContent,
    least: n.textContent.includes("at least"),
    chart: [...n.querySelectorAll(".tc .tc-v")].map((t) => t.textContent),
    would: n.querySelector(".would-v")?.textContent ?? null,
    counts: n.querySelector(".cov").textContent,
  })));
  assert.deepEqual(cols, [
    { big: "at least1 m 59 s1 m 59 s, 119,200 ms", least: true, chart: ["9 m 25 s", "\u2265 1 m 07 s", "\u2265 52 s"], would: null, counts: "1 figure unknown, 2 planner legs unverified, 1 conflicting receipt." },
    { big: "2 m 38 s2 m 38 s, 157,740 ms", least: false, chart: ["1 m 02 s", "2 m 38 s", "0 s", "1 m 01 s"], would: "1 m 01 s1 m 01 s, 61,000 ms", counts: "0 figures unknown, 1 planner leg unverified, 0 conflicting receipts." },
  ]);
  // Every bar of both runs on one scale: 564,812 ms of commands ran in the PR run.
  const bars = await chartRows(cdp, "#score .tc");
  for (const b of bars) assert.ok(Math.abs(b.ratio - (Number(b.value) > 0 ? Math.max(0.006, Number(b.value) / 564812) : 0)) < 0.006, `${b.run} ${b.kind} is drawn to scale (${b.ratio})`);
  // Nothing anywhere shows saved plus would-save or a cross-run difference. The two runs are added
  // up in one place only, the block that counts each attempt once; nothing outside it shows a
  // cross-run sum. Every text node and attribute in the page, chart titles included, apart from the
  // embedded data, and the same without that block.
  const textOf = (withoutAcross) => run(cdp, (skip) => {
    const out = [];
    const away = (el) => Boolean(el.closest(skip ? "#stoop-data, script, style, #across" : "#stoop-data, script, style"));
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) if (!away(n.parentElement)) out.push(n.textContent);
    for (const el of document.body.querySelectorAll("*")) if (!away(el)) for (const a of el.attributes) out.push(a.value);
    return out.join("\n");
  }, withoutAcross);
  const everything = await textOf(false);
  const outside = await textOf(true);
  // The sums: queue time saved plus its projection, and each run's time saved and inside-jobs time
  // added across runs. The differences: time saved, inside-jobs time and command time, run to run.
  // Each is looked for as a number, with thousands separators and as the report's compact duration.
  const compact = (ms) => {
    const tenths = Math.round(ms / 100);
    if (tenths < 100) return `${(tenths / 10).toFixed(1)} s`;
    const t = Math.round(ms / 1000);
    return t < 60 ? `${t} s` : `${Math.floor(t / 60)} m ${String(t % 60).padStart(2, "0")} s`;
  };
  const shows = (s, hay = everything) => new RegExp(`(?<![\\d.,]|\\bm |\\bh )${s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\d,])`).test(hay);
  assert.ok(shows(compact(157740)) && shows("157,740") && shows(compact(52000)), "the search finds figures the page does show");
  for (const ms of [157740 + 61000, 157740 - 119200, 157740 - 67200, 564812 - 61740]) {
    for (const s of [String(ms), ms.toLocaleString("en-US"), compact(ms)]) assert.ok(!shows(s), `nothing shows ${s}`);
  }
  for (const ms of [119200 + 157740, 67200 + 157740]) {
    for (const s of [String(ms), ms.toLocaleString("en-US"), compact(ms)]) {
      assert.ok(shows(s), `the block adding both runs shows ${s}`);
      assert.ok(!shows(s, outside), `nothing outside that block shows ${s}`);
    }
  }
  const text = await run(cdp, () => document.body.innerText);
  assert.doesNotMatch(text, /\bfaster\b|\bslower\b|speed-?up of|\b\d+(\.\d+)?\s?[x\u00d7]\b|\bdifference of\b|[+\u2212]\s?\d/i);
  const notes = await heroNotes(cdp);
  assert.match(notes.text, /Would-save is a projection and is never added to Saved/);
  assert.doesNotMatch(notes.text, /collected before stoop recorded planner time/);
  assert.deepEqual(problems, []);
  cdp.close();
});

// The estimate on the page, read back: each run's figure and coverage, its class rows, and the
// glance strip's answer per run. The expected figures are worked out in support/report.mjs. A run with
// time on Namespace has a second figure and a fourth number on each of those rows, both at overage; a
// run without any has neither key, so an exact match also says nothing was repriced.
// Text as a sighted reader gets it: screen-reader copies left out, spacing collapsed.
const SEEN = "(el) => { const c = el.cloneNode(true); for (const s of c.querySelectorAll('.sr')) s.remove(); return c.textContent.replace(/\\s+/g, ' ').trim(); }";
const costsOf = (cdp) => cdp.evaluate(`(() => { const seen = ${SEEN}; return [...document.querySelectorAll("#costs .cost-num")].map((n) => ({
  value: n.dataset.value,
  shown: seen(n.querySelector(".big")),
  ...Object.fromEntries([...n.querySelectorAll('[data-metric="cost-overage-usd-micros"]')].map((o) => ["overage", o.dataset.value])),
  ...Object.fromEntries([...n.querySelectorAll(".prepaid")].map((p) => ["prepaid", seen(p)])),
  state: n.querySelector(".ev").dataset.state,
  unpriced: n.querySelector('[data-metric="unpriced-ms"]').dataset.value,
  classes: [...n.querySelectorAll(".cls li:not(.cls-sum)")].map((li) => ["class", "value", "ms", "overage"].filter((k) => k in li.dataset).map((k) => li.dataset[k]).join(" ")),
})); })()`);
const glanceOf = (cdp) => cdp.evaluate(`(() => { const seen = ${SEEN}; return Object.fromEntries([...document.querySelectorAll("#glance [data-glance]")]
  .map((r) => [r.dataset.glance + ":" + (r.dataset.run ?? "-"), { value: r.dataset.value, text: seen(r.querySelector(".gl-v")), ...Object.fromEntries([...r.querySelectorAll(".prepaid")].map((p) => ["prepaid", seen(p)])) }])); })()`);

test("a priced report shows each attempt's estimated runner cost, its classes and its unpriced time first", async () => {
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(pricedReport()).html, view);
    // PR run: 620 on Linux x64 plus Namespace 4x8, 5,200 at overage and 3,466 prepaid, and 61,000 ms on a
    // self-hosted runner unpriced. Queue run: 15,774 on Linux x64, nothing unpriced and nothing on
    // Namespace, so one figure. Zero-time classes are not drawn.
    assert.deepEqual(await costsOf(cdp), [
      { value: "4086", overage: "5820", shown: "$0.006 with Namespace at overage rates", prepaid: "$0.004 with Namespace at prepaid rates", state: "partial", unpriced: "61000", classes: ["github-linux-x64 620 6200", "namespace-linux-amd64-4x8 3466 52000 5200", "not-priced unknown 61000"] },
      { value: "15774", shown: "$0.016", state: "observed", unpriced: "0", classes: ["github-linux-x64 15774 157740"] },
    ]);
    const glance = await glanceOf(cdp);
    const flags = await run(cdp, () => ({ bad: document.querySelectorAll("#attention .flags li.problem").length, notes: document.querySelectorAll("#attention .flags li.note").length }));
    assert.deepEqual(glance, {
      // No paired command times in this file: not compared, never a zero difference.
      "compare:0": { value: "not-in-report", text: "Not compared" },
      "compare:1": { value: "not-in-report", text: "Not compared" },
      "cost:0": { value: "4086", text: "$0.006 with Namespace at overage rates", prepaid: "$0.004 with Namespace at prepaid rates" },
      "cost:1": { value: "15774", text: "$0.016" },
      "attention:-": { value: String(flags.bad), text: `${flags.bad} problems` },
    });
    // The figures come first: the glance strip and the estimate are on screen without opening anything.
    const first = await run(cdp, () => {
      const g = document.getElementById("glance").getBoundingClientRect();
      const how = [...document.querySelectorAll("#score details.how")];
      return { glance: g.height > 0, closed: how.every((d) => !d.open), count: how.length, note: document.querySelector('#score [data-glance="attention"] .gl-q').textContent };
    });
    assert.ok(first.glance && first.closed && first.count > 4, `every reading note is closed at ${view.width}`);
    assert.match(first.note, new RegExp(`^${flags.notes} notes besides`));
    const unpriced = await run(cdp, () => [...document.querySelectorAll("#attention .flags li .t")].map((t) => t.textContent).filter((t) => /runner price/.test(t)));
    assert.deepEqual(unpriced, ["PR run: 1 m 01 s of time saved has no runner price"]);
    // The formula and the sources wait behind the estimate's disclosure; the shadow estimate is never added.
    const how = await run(cdp, () => { const d = [...document.querySelectorAll("#costs > details.how")].at(-1); d.open = true; return d.innerText; });
    assert.match(how, /estimate, not a bill/);
    assert.match(how, /Rate table: stoop-rates\/2\./);
    assert.equal(await run(cdp, () => document.querySelector('[data-metric="projected-usd-micros"]').dataset.value), "0");
    // A job and a planner leg name their runner, or say it is not priced. No runner label reaches the page.
    await click(cdp, '#explorer tr.jobrow[data-job="102"] button.open');
    await click(cdp, '#explorer tr.jobrow[data-job="109"] button.open');
    const runners = await run(cdp, () => Object.fromEntries([...document.querySelectorAll("tr.detail")].map((tr) => {
      const dt = [...tr.querySelectorAll(".facts dt")].find((d) => d.textContent === "Runner");
      return [tr.dataset.job, dt.nextElementSibling.textContent];
    })));
    assert.deepEqual(runners, { 102: "GitHub-hosted Linux x64, $0.006 a minute", 109: "Not priced" });
    await click(cdp, '[data-plan="all"]');
    assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#planner tr.planrow")].map((r) => `${r.dataset.key} ${r.querySelector(".runner").dataset.runner}`).sort()),
      ["leg-1 not-priced", "leg-5 namespace-linux-amd64-4x8", "leg-6 not-priced", "leg-b github-linux-x64", "leg-e not-priced", "leg-r not-priced"]);
    assert.deepEqual(await seenOf(cdp, '#planner [data-runner^="namespace-"], #planner [data-runner^="github-"]'),
      ["Namespace Linux amd64 4x8, $0.006 a minute in overage, $0.004 prepaid", "GitHub-hosted Linux x64, $0.006 a minute"]);
    assert.equal(await run(cdp, () => /ubuntu-|nscloud|macos-|windows-|runs-on/i.test(document.getElementById("top").textContent + document.getElementById("main").textContent)), false);
    const m = await run(cdp, measure);
    assert.ok(m.scrollWidth <= m.vw && !m.offenders.length && !m.clipped.length && !m.contrast.length, `${view.width}: ${JSON.stringify(m)}`);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// Bars drawn from one zero on one scale: each fill's length against the widest track among them, so a
// track narrower than its neighbours, which would stretch or shrink its bar, fails too.
const vsRows = (cdp, selector) => run(cdp, (s) => {
  const rows = [...document.querySelectorAll(`${s} .vs-r`)];
  const wide = Math.max(...rows.map((r) => r.querySelector(".vs-t").getBoundingClientRect().width));
  return rows.map((r) => {
    const f = r.querySelector(".vs-f");
    return { side: r.dataset.side, value: r.dataset.value, ratio: f ? Math.round((f.getBoundingClientRect().width / wide) * 1000) / 1000 : 0 };
  });
}, selector);
const seenOf = (cdp, selector) => cdp.evaluate(`(() => { const seen = ${SEEN}; return [...document.querySelectorAll(${JSON.stringify(selector)})].map(seen); })()`);

test("Full, Ran and Saved lead the report on one scale, per attempt, across attempts and per command", async () => {
  // PR run: Full 102,996 ms and Ran 44,562 ms over 8 of 19 commands, Saved 58,434; Queue run:
  // 170,940 and 13,200 over 9 of 17, Saved 157,740. Every glance bar shares the largest, 170,940.
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(comparedReport()).html, view);
    const glance = await glanceOf(cdp);
    assert.deepEqual([glance["compare:0"], glance["compare:1"]], [{ value: "58434", text: "58 s saved" }, { value: "157740", text: "2 m 38 s saved" }]);
    assert.deepEqual(await seenOf(cdp, '#glance [data-glance="compare"] .gl-q'), ["57% of Full \u00b7 8 of 19 commands paired", "92% of Full \u00b7 9 of 17 commands paired"]);
    assert.deepEqual(await seenOf(cdp, "#glance .gl-compare .vs-l"), ["Full", "Ran", "Full", "Ran"]);
    const bars = await vsRows(cdp, "#glance");
    assert.deepEqual(bars.map((b) => `${b.side} ${b.value}`), ["without 102996", "with 44562", "without 170940", "with 13200"]);
    for (const b of bars) assert.ok(Math.abs(b.ratio - Number(b.value) / 170940) < 0.01, `${view.width}: ${b.side} ${b.value} is drawn to the shared scale (${b.ratio})`);
    // One basis only: no earlier without/with wording, and the reading note says why a command that ran saves nothing.
    const scorecard = await run(cdp, () => document.getElementById("score").innerText + document.getElementById("costs").innerText);
    assert.doesNotMatch(scorecard, /without stoop|with stoop|time saved by skips/i);
    const how = await run(cdp, () => { const d = document.querySelector("#glance .gl-compare details.how"); const closed = !d.open; d.open = true; return { closed, text: d.innerText }; });
    assert.ok(how.closed);
    assert.match(how.text, /A command that ran does the same work either way, so its Full and Ran match and it saves nothing/);
    assert.match(how.text, /lookup, restore and replay time is on neither side/);
    // Across the two attempts, each counted once. It leads, and no second recorded total repeats it.
    const across = await run(cdp, () => { const a = document.querySelector("#across .across-vs"); return { ...a.dataset, first: a === document.querySelector("#across .across-total").firstElementChild, sum: document.querySelectorAll("#across .across-sum").length }; });
    assert.deepEqual(across, { metric: "across-compare", value: "216174", attempts: "2", of: "2", without: "273936", with: "57762", first: true, sum: 0 });
    assert.deepEqual(await seenOf(cdp, "#across .across-vs .gl-q"), ["79% of Full \u00b7 17 of 36 commands paired"]);
    // Below, Saved is split by mechanism only: no repeated headline figure, no command-time row,
    // no shadow row for the active PR planner, and the Queue run's older shadow projection kept apart.
    assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#score .hero-num")].map((n) => `${n.dataset.source} ${n.dataset.value} ${n.querySelectorAll(".big").length}`)), ["pairs 58434 0", "pairs 157740 0"]);
    assert.deepEqual((await chartRows(cdp, "#score .tc")).map((b) => `${b.run} ${b.kind} ${b.value}`), ["0 post 6434", "0 planner 52000", "1 post 157740", "1 planner 0", "1 projected 61000"]);
    // Every command in the PR run: its pair, or that it has none. Unknown is never zero.
    await click(cdp, '[data-filter="cmd-all"]');
    const report = comparedReport();
    const expected = report.runs[0].jobs.flatMap((j) => j.commands.map((c) => `${j.id} ${c.key} ${c.without_ms ?? "unpaired"} ${c.with_ms ?? "unpaired"}`)).sort();
    assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key", "without", "with"]), expected);
    assert.equal(expected.filter((r) => !r.endsWith("unpaired")).length, Object.keys(COMPARE_PAIRS).length);
    assert.deepEqual(await seenOf(cdp, "#rows table.commands thead th"), ["Job", "Key", "Decision", "Reason", "Time", "Prior", "Full", "Ran", "Saved", "Replay", "Published", "Path guard"]);
    // A stooped command is its prior on the Full side and nothing on the Ran side; a command that ran, and one that
    // exited after its prior, are the same on both sides; an unpaired command is unknown.
    const cells = [];
    for (const n of [1, 3, 6, 7]) cells.push((await seenOf(cdp, `#rows tr.cmdrow[data-key="${key(n)}"] .c-without, #rows tr.cmdrow[data-key="${key(n)}"] .c-with, #rows tr.cmdrow[data-key="${key(n)}"] .c-change`)).join(" / "));
    assert.deepEqual(cells, ["4.00 s / 0 ms / 4.00 s", "812 ms / 812 ms / 0 ms", "2.50 s / 2.50 s / 0 ms", "not paired / not paired / unknown"]);
    assert.deepEqual(await seenOf(cdp, `#rows tr.cmdrow[data-key="${key(4)}"] .c-without, #rows tr.cmdrow[data-key="${key(4)}"] .c-time`), ["41.25 s", "41.25 s"], "a command's pair reads at its own time's precision");
    // Each job's Saved comes from its paired commands only, and a job without a pair is unknown.
    await click(cdp, '[data-filter="job-all"]');
    assert.deepEqual(await run(cdp, () => [102, 103, 104, 105].map((id) => document.querySelector(`#rows tr.jobrow[data-job="${id}"] .c-saved data`)?.value ?? "none")), ["5534", "0", "900", "none"]);
    assert.equal(await run(cdp, () => document.querySelector("#rows table.jobs thead th:nth-child(4)").textContent), "Saved");
    // A job record compares its own paired commands, out of the larger of its keys and its ledger.
    await click(cdp, '#explorer tr.jobrow[data-job="104"] button.open');
    await click(cdp, '#explorer tr.jobrow[data-job="105"] button.open');
    const jobs = await run(cdp, () => [...document.querySelectorAll("tr.detail .jobvs")].map((s) => ({ ...s.dataset })));
    assert.deepEqual(jobs, [{ paired: "3", of: "3", without: "44650", with: "43750" }, { paired: "0", of: "2" }]);
    assert.deepEqual(await seenOf(cdp, "tr.detail .jobvs .vs-net, tr.detail .jobvs p"), ["900 ms saved", "2% of Full \u00b7 3 of 3 commands paired", "No command in this job has both times."]);
    assert.deepEqual(await rowSet(cdp, 'tr.detail[data-job="104"] tr.reccmd', ["key", "without", "with"]), [`${key(4)} 41250 41250`, `${key(5)} 900 0`, `${key(6)} 2500 2500`]);
    assert.equal(await run(cdp, () => [...document.querySelectorAll('tr.detail[data-job="104"] .counters dt')].map((d) => d.textContent).includes("Legacy saved time (net)")), true);
    const m = await run(cdp, measure);
    assert.ok(m.scrollWidth <= m.vw && !m.offenders.length && !m.clipped.length && !m.contrast.length, `${view.width}: ${JSON.stringify(m)}`);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("an early exit saves only the work it did not do, a job's coverage counts its ledger, and Saved reconciles with its cost", async () => {
  // An early exit 2,500 ms into a 6,000 ms command: Full 6,000, Ran 2,500, Saved 3.5 s.
  const early = await open(renderReport(withRun(comparedReport(), 0, (r) => { Object.assign(r.jobs.find((j) => j.id === 104).commands[2], { without_ms: 6000, with_ms: 2500 }); })).html, MOBILE);
  await click(early.cdp, '[data-filter="cmd-all"]');
  assert.deepEqual(await seenOf(early.cdp, `#rows tr.cmdrow[data-key="${key(6)}"] .c-without, #rows tr.cmdrow[data-key="${key(6)}"] .c-with, #rows tr.cmdrow[data-key="${key(6)}"] .c-change`), ["6.00 s", "2.50 s", "3.50 s"]);
  assert.deepEqual(early.problems, []);
  early.cdp.close();
  // A ledger that counts more commands than were itemized: the rest are unpaired, and a repeated key counts once.
  const ledger = await open(renderReport(withRun(comparedReport(), 0, (r) => {
    const build = r.jobs.find((j) => j.id === 104);
    build.totals.commands = 5;
    build.commands.push({ ...build.commands[1] });
  })).html);
  await click(ledger.cdp, '#explorer tr.jobrow[data-job="104"] button.open');
  assert.deepEqual(await run(ledger.cdp, () => ({ ...document.querySelector('tr.detail[data-job="104"] .jobvs').dataset })), { paired: "3", of: "5", without: "44650", with: "43750" });
  assert.deepEqual(ledger.problems, []);
  ledger.cdp.close();
  // Full minus Ran, the savings record and the priced plus unpriced time are one figure.
  const { cdp, problems } = await open(renderReport(comparedReport()).html);
  const tie = await run(cdp, () => [...document.querySelectorAll("#costs .cost-num")].map((n, i) => {
    const g = document.querySelector(`#glance [data-glance="compare"][data-run="${i}"]`);
    const ms = (sel) => Number(n.querySelector(`${sel} data`).value);
    return [Number(g.dataset.value), ms(".cc:nth-child(1)") + ms(".cc:nth-child(2)")];
  }));
  assert.deepEqual(tie, [[58434, 58434], [157740, 157740]]);
  assert.deepEqual((await costsOf(cdp)).map((c) => [c.value, c.unpriced, c.classes]), [["4109", "0", ["github-linux-x64 643 6434", "namespace-linux-amd64-4x8 3466 52000 5200"]], ["15774", "0", ["github-linux-x64 15774 157740"]]]);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("a run with no paired command reads as not compared, a legacy figure stays apart, and an attempt given twice is compared once", async () => {
  // matched 0: comparison unavailable and its savings record carries nothing; never a zero difference.
  const none = await open(renderReport(withRun(comparedReport(), 0, (r) => {
    r.comparison = { without_ms: 0, with_ms: 0, matched: 0, unmatched: 19 };
    Object.assign(r.savings, { realized_ms: 0, planner_ms: 0, post_launch_ms: 0 });
    r.savings.cost = costOf([], 0, 0);
    r.jobs.forEach((j) => j.commands.forEach((c) => { delete c.without_ms; delete c.with_ms; }));
  })).html);
  assert.deepEqual((await glanceOf(none.cdp))["compare:0"], { value: "unavailable", text: "Not compared" });
  assert.deepEqual(await seenOf(none.cdp, '#glance [data-glance="compare"][data-run="0"] .gl-q'), ["No command had both times; 19 commands unpaired."]);
  assert.deepEqual(await run(none.cdp, () => ({ ...document.querySelector("#across .across-vs").dataset })), { metric: "across-compare", value: "157740", attempts: "1", of: "2", without: "170940", with: "13200" });
  assert.deepEqual(await seenOf(none.cdp, "#across .across-vs .who"), ["Full and Ran, 1 of 2 attempts compared"]);
  assert.deepEqual(none.problems, []);
  none.cdp.close();
  // The same attempt twice: compared once, from the record collected last.
  const twice = await open(renderReport(withRun(comparedReport(), 1, (r) => { r.id = 9100000002; r.attempt = 1; })).html);
  assert.deepEqual(await run(twice.cdp, () => ({ ...document.querySelector("#across .across-vs").dataset })), { metric: "across-compare", value: "157740", attempts: "1", of: "1", without: "170940", with: "13200" });
  assert.deepEqual(twice.problems, []);
  twice.cdp.close();
  // A file without pairs: no bars, and its recorded figure is labelled with its own scope.
  const old = await open(renderReport(savingsReport()).html, MOBILE);
  await click(old.cdp, '[data-filter="cmd-all"]');
  assert.equal(await run(old.cdp, () => document.querySelectorAll(".vs, .jobvs, td.c-without").length), 0);
  assert.deepEqual(await seenOf(old.cdp, '#glance [data-glance="compare"] .gl-q'), ["No Full and Ran times in this report. Time saved, not paired: at least 1 m 59 s.", "No Full and Ran times in this report. Time saved, not paired: 2 m 38 s."]);
  assert.deepEqual(old.problems, []);
  old.cdp.close();
  // A legacy v1 CLI report: its saved_ms is kept apart, labelled legacy, never Saved.
  const legacy = await open(renderReport(singleReport()).html);
  assert.deepEqual(await seenOf(legacy.cdp, '#glance [data-glance="compare"] .gl-q, #score .hero-num .scope'), ["No Full and Ran times in this report. Legacy CLI time saved, kept separate: at least 1 m 07 s.", "Legacy CLI time saved, net of stoop\u2019s own overhead. Kept apart from Full and Ran."]);
  assert.equal(await run(legacy.cdp, () => document.querySelector("#rows table.jobs thead th:nth-child(4)").textContent), "Legacy saved");
  assert.deepEqual(legacy.problems, []);
  legacy.cdp.close();
});

test("small paid estimates stay visible, free needs rate evidence, and missing savings is not a zero", async () => {
  const one = (cost, savings) => { const r = publicReport(); r.runs[0].visibility = "private"; if (savings) Object.assign(r.runs[0].savings, savings); r.runs[0].savings.cost = cost; return r; };
  const read = async (report) => {
    const { cdp, problems } = await open(renderReport(report).html, MOBILE);
    const out = {
      glance: (await glanceOf(cdp))["cost:0"],
      qual: (await seenOf(cdp, '#glance [data-glance="cost"] .gl-q'))[0],
      big: (await costsOf(cdp))[0].shown,
      state: await run(cdp, () => document.querySelector("#costs .cost-num .ev").textContent),
      classes: await seenOf(cdp, "#costs .cls li:not(.cls-sum) .cls-v"),
    };
    assert.deepEqual(problems, []);
    cdp.close();
    return out;
  };
  // 620 millionths of a dollar on GitHub Linux x64 reads as $0.00062, never $0.00.
  const priced = await read(pricedReport());
  assert.deepEqual(priced.classes, ["$0.00062", "overage $0.005 prepaid $0.003", "no estimate", "$0.016"]);
  // 5 ms on a paid runner floors to zero millionths: under one millionth, priced, and not free.
  const tiny = await read(one(costOf([classRow("github-linux-x64", 6000, 5)], 5, 0), { realized_ms: 5, planner_ms: 0, post_launch_ms: 5 }));
  assert.deepEqual(tiny, { glance: { value: "0", text: "under $0.000001" }, qual: "Estimate at published prices, not a bill.", big: "under $0.000001", state: "Every saving priced", classes: ["under $0.000001"] });
  // Every saving on a runner whose published rate is zero: free, from the rate, not the amount.
  const free = await read(one(costOf([classRow("github-linux-x64", 0, 119200)], 119200, 0)));
  assert.deepEqual(free, { glance: { value: "0", text: "$0.00" }, qual: "Free at published rates.", big: "$0.00", state: "Free at published rates", classes: ["$0.00"] });
  // No timed savings, two untimed figures: no measured savings, not "nothing saved" and not $0.00.
  const empty = await read(one(costOf([], 0, 0), { realized_ms: 0, planner_ms: 0, post_launch_ms: 0, unknown: 2 }));
  assert.deepEqual(empty, { glance: { value: "0", text: "No estimate" }, qual: "No measured savings to price.", big: "No estimate", state: "No measured savings", classes: [] });
});

test("a public repository's standard runners read as free, an older report as not priced, and an unknown class as not priced", async () => {
  const pub = await open(renderReport(publicReport()).html, MOBILE);
  // 52,000 ms at $0.006 is 5,200 to the millionth. One and a half times the rounded 3,466 would be 5,199.
  assert.deepEqual(await costsOf(pub.cdp), [{ value: "3466", overage: "5200", shown: "$0.005 with Namespace at overage rates", prepaid: "$0.003 with Namespace at prepaid rates", state: "partial", unpriced: "61000", classes: ["github-linux-x64 0 6200", "namespace-linux-amd64-4x8 3466 52000 5200", "not-priced unknown 61000"] }]);
  assert.deepEqual(await pub.cdp.evaluate(`(() => { const seen = ${SEEN}; return [...document.querySelectorAll("#costs .cls li:not(.cls-sum)")].map((li) => seen(li.querySelector(".cls-v")) + " / " + seen(li.querySelector(".cls-m")).replace(/^.*?(?: at | on |, )/, "")); })()`),
    ["$0.00 / free in public repositories", "overage $0.005 prepaid $0.003 / $0.006 a minute in overage, $0.004 prepaid", "no estimate / runners with no known price"]);
  pub.cdp.close();

  // A file written before stoop priced runner time: every run says not priced, and no estimate appears.
  const old = await open(renderReport(savingsReport()).html);
  assert.deepEqual(await glanceOf(old.cdp).then((g) => [g["cost:0"], g["cost:1"]]), [{ value: "not-in-report", text: "Not priced" }, { value: "not-in-report", text: "Not priced" }]);
  assert.deepEqual(await run(old.cdp, () => [...document.querySelectorAll('#costs [data-metric]')].map((e) => `${e.dataset.metric} ${e.dataset.value}`)),
    ["cost-usd-micros not-in-report", "unpriced-ms not-in-report", "cost-usd-micros not-in-report", "unpriced-ms not-in-report"]);
  assert.equal(await run(old.cdp, () => document.querySelectorAll("#costs .usd, #glance .usd, #planner .runner").length), 0);
  assert.deepEqual(old.problems, []);
  old.cdp.close();

  // A runner class with no rate in the file, or one stoop would not write: noted, never priced.
  const odd = pricedReport();
  odd.runs[0].jobs.find((j) => j.id === 102).runner_class = "github-macos";
  odd.runs[0].jobs.find((j) => j.id === 104).runner_class = "GPU large";
  const { cdp, problems } = await open(renderReport(odd).html);
  await click(cdp, '#explorer tr.jobrow[data-job="102"] button.open');
  await click(cdp, '#explorer tr.jobrow[data-job="104"] button.open');
  const shown = await run(cdp, () => [...document.querySelectorAll("tr.detail")].map((tr) => [...tr.querySelectorAll(".facts dt")].find((d) => d.textContent === "Runner").nextElementSibling.textContent));
  assert.deepEqual(shown, ["Not priced", "Not priced"]);
  const notes = await run(cdp, () => document.getElementById("notes").textContent);
  assert.match(notes, /job 102 names runner class github-macos, which has no rate in this report/);
  assert.match(notes, /job 104 names a runner class stoop would not write/);
  assert.equal((await costsOf(cdp))[0].value, "4086", "the file's own estimate is shown unchanged");
  assert.deepEqual(problems, []);
  cdp.close();
});

// Published rates in millionths of a dollar a minute, written out again from src/report/price.rs.
const RATES = {
  "github-linux-arm64": 5000, "github-linux-slim": 2000, "github-linux-x64": 6000, "github-macos": 62000, "github-windows-arm64": 10000, "github-windows-x64": 10000,
  "namespace-linux-amd64-2x4": 2000, "namespace-linux-amd64-4x8": 4000, "namespace-linux-amd64-8x16": 8000,
};
// Namespace's price for the same sizes past a plan's included minutes, which only the page holds.
const OVERAGE = { "namespace-linux-amd64-2x4": 3000, "namespace-linux-amd64-4x8": 6000, "namespace-linux-amd64-8x16": 12000 };

test("the estimate shows each runner size's published rate and its arithmetic, and cites where the rates come from", async () => {
  // One run that saved time on every size stoop prices. Each amount is worked out again here, from the
  // time and the rate, in whole millionths of a dollar.
  const times = {
    "github-linux-arm64": 90000, "github-linux-slim": 61001, "github-linux-x64": 157740, "github-macos": 12345678, "github-windows-arm64": 1, "github-windows-x64": 600000,
    "namespace-linux-amd64-2x4": 621400, "namespace-linux-amd64-4x8": 52000, "namespace-linux-amd64-8x16": 52000,
  };
  const ids = Object.keys(times);
  const saved = ids.reduce((a, id) => a + times[id], 0);
  const report = publicReport();
  report.runs[0].visibility = "private";
  Object.assign(report.runs[0].savings, { realized_ms: saved, planner_ms: 0, post_launch_ms: saved, cost: costOf(ids.map((id) => classRow(id, RATES[id], times[id])), saved, 0) });
  Object.assign(report.runs[0].jobs[0], { runner_class: null, observed_runner_class: "namespace-linux-amd64-8x16" });
  const micros = (id, rate) => (BigInt(times[id]) * BigInt(rate)) / 60000n;
  const dollars = (u) => `$${u / 1000000n}.${String(u % 1000000n).padStart(6, "0")}`;
  const working = (id, rate) => `${times[id].toLocaleString("en-US")} ms \u00d7 $${(rate / 1e6).toFixed(3)} \u00f7 60,000 = ${dollars(micros(id, rate))}`;
  const total = (rateOf) => dollars(ids.reduce((a, id) => a + micros(id, rateOf(id)), 0n));
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(report).html, view);
    // One line for a size with one price, and two for a Namespace size, overage first.
    const sums = await seenOf(cdp, "#costs .cls-x");
    assert.deepEqual(sums, ids.flatMap((id) => (OVERAGE[id] ? [working(id, OVERAGE[id]), working(id, RATES[id])] : [working(id, RATES[id])])));
    // Some of them by hand, so a slip in the line above cannot agree with one on the page.
    assert.equal(sums[2], "157,740 ms \u00d7 $0.006 \u00f7 60,000 = $0.015774");
    assert.equal(sums[3], "12,345,678 ms \u00d7 $0.062 \u00f7 60,000 = $12.757200");
    assert.deepEqual(sums.slice(6, 8), ["621,400 ms \u00d7 $0.003 \u00f7 60,000 = $0.031070", "621,400 ms \u00d7 $0.002 \u00f7 60,000 = $0.020713"]);
    assert.deepEqual(await seenOf(cdp, "#costs .cls-sum .cls-n, #costs .cls-sum .cls-v"), ["Added up, Namespace at overage", total((id) => OVERAGE[id] ?? RATES[id]), "Added up, Namespace at prepaid", total((id) => RATES[id])]);
    // Each bar is as long as the amount its row leads with, on one scale: the macOS row is the longest.
    const bars = await run(cdp, () => [...document.querySelectorAll("#costs .cls li[data-rate]")].map((li) => [Number(li.dataset.overage ?? li.dataset.value), (li.querySelector(".sb-in")?.getBoundingClientRect().width ?? 0) / li.querySelector(".sb").getBoundingClientRect().width]));
    for (const [u, ratio] of bars) assert.ok(Math.abs(ratio - (u ? Math.max(0.01, u / 12757200) : 0)) < 0.002, `${view.width}: ${u} is drawn to scale (${ratio})`);
    // A Namespace class names its size, which is spelled out beside it.
    const size = { "namespace-linux-amd64-2x4": " / 2 vCPU, 4 GB of memory", "namespace-linux-amd64-4x8": " / 4 vCPU, 8 GB of memory", "namespace-linux-amd64-8x16": " / 8 vCPU, 16 GB of memory" };
    assert.deepEqual(await run(cdp, () => [...document.querySelectorAll("#costs .cls li[data-rate] .cls-n")].map((n) => [...n.childNodes].map((c) => c.textContent).join(" / "))), ids.map((id) => PRICED[id] + (size[id] ?? "")));
    const how = await run(cdp, () => {
      const d = [...document.querySelectorAll("#costs > details.how")].at(-1);
      d.open = true;
      return { text: d.innerText, links: [...d.querySelectorAll("a")].map((a) => [a.getAttribute("href"), a.target, a.rel, a.referrerPolicy]) };
    });
    assert.deepEqual(how.links, PRICE_LISTS.map((href) => [href, "_blank", "noopener noreferrer", "no-referrer"]));
    for (const said of [
      /Saved time \(Full minus Ran\) in milliseconds, times its published price a minute, divided by the 60,000 milliseconds in a minute/,
      /list price for private repositories\. Its standard runners are free in public ones/,
      /Linux unit-minute at \$0\.0015 in overage and \$0\.001 prepaid/,
      /cannot tell which Namespace rate applied, so it shows both\. Once a plan\u2019s included minutes are used, read the overage estimate/,
      /estimate, not a bill/,
      /The estimate excludes discounts, included minutes and each provider\u2019s minimum charges and rounding rules/,
    ]) assert.match(how.text, said);
    const m = await run(cdp, measure);
    assert.ok(m.scrollWidth <= m.vw && !m.offenders.length && !m.clipped.length && !m.contrast.length, `${view.width}: ${JSON.stringify(m)}`);
    assert.deepEqual(problems, []);
    cdp.close();
  }
  // Commands without both times are in neither figure, and the estimate says how many there were.
  const compared = await open(renderReport(withRun(comparedReport(), 1, (r) => { r.comparison.unmatched = 1; })).html);
  assert.deepEqual(await seenOf(compared.cdp, '#costs [data-metric="cost-unpaired"]'), ["11 commands had no Full and Ran times, so they add nothing to this estimate.", "1 command had no Full and Ran times, so it adds nothing to this estimate."]);
  assert.deepEqual(compared.problems, []);
  compared.cdp.close();
});

test("Namespace time leads with overage, each size rounded down on its own, and a cost from an older rate table is not repriced", async () => {
  const report = (times, { projected = {}, rates } = {}) => {
    const ids = [...new Set([...Object.keys(times), ...Object.keys(projected)])].sort();
    const [saved, would] = [times, projected].map((t) => Object.values(t).reduce((a, ms) => a + ms, 0));
    return withRun(publicReport(), 0, (r) => {
      r.visibility = "private";
      Object.assign(r.savings, { realized_ms: saved, planner_ms: 0, post_launch_ms: saved, projected_ms: would, cost: costOf(ids.map((id) => classRow(id, RATES[id], times[id] ?? 0, projected[id] ?? 0)), saved, would, rates) });
    });
  };
  // 50, 5 and 4 ms cost 2.5, 0.5 and 0.8 millionths at overage and 1.67, 0.33 and 0.53 prepaid. Rounded
  // down one by one they add up to 2 and 1. Rounding the sum would give 3, and 1.5 times prepaid 1.
  for (const view of [DESKTOP, MOBILE]) {
    const small = await open(renderReport(report({ "namespace-linux-amd64-2x4": 50, "namespace-linux-amd64-4x8": 5, "namespace-linux-amd64-8x16": 4 })).html, view);
    assert.deepEqual(await costsOf(small.cdp), [{
      value: "1", overage: "2", shown: "$0.000002 with Namespace at overage rates", prepaid: "$0.000001 with Namespace at prepaid rates", state: "observed", unpriced: "0",
      classes: ["namespace-linux-amd64-2x4 1 50 2", "namespace-linux-amd64-4x8 0 5 0", "namespace-linux-amd64-8x16 0 4 0"],
    }]);
    assert.deepEqual((await seenOf(small.cdp, "#costs .cls li[data-rate] .cls-v")).slice(1), Array(2).fill("overage under $0.000001 prepaid under $0.000001"), "a paid amount under a millionth is not zero");
    // Overage comes first and larger wherever the two stand together, and a label that wraps stays with its own figure.
    const placed = await run(small.cdp, () => [...document.querySelectorAll("#glance .prepaid, #costs .prepaid")].map((p) => {
      const lead = p.previousElementSibling;
      const size = (e) => parseFloat(getComputedStyle(e.querySelector("data")).fontSize);
      const gap = (a, b) => b.getBoundingClientRect().top - a.getBoundingClientRect().bottom;
      const label = lead.querySelector(".u");
      return { first: gap(lead, p) > 0, larger: size(lead) > size(p), own: gap(lead.querySelector("data"), label) < gap(label, p) };
    }));
    assert.deepEqual(placed, Array(2).fill({ first: true, larger: true, own: true }), `${view.width}`);
    const m = await run(small.cdp, measure);
    assert.ok(m.scrollWidth <= m.vw && !m.offenders.length && !m.clipped.length && !m.contrast.length, `${view.width}: ${JSON.stringify(m)}`);
    assert.deepEqual(small.problems, []);
    small.cdp.close();
  }

  // A shadow projection on Namespace has both rates too, from its own time. The estimate it is never
  // added to saved time on GitHub only, so that one stays a single figure.
  const shadow = await open(renderReport(report({ "github-linux-x64": 60000 }, { projected: { "namespace-linux-amd64-8x16": 300000 } })).html);
  assert.deepEqual((await costsOf(shadow.cdp)).map(({ value, shown, overage, prepaid }) => ({ value, shown, overage, prepaid })), [{ value: "6000", shown: "$0.006", overage: undefined, prepaid: undefined }]);
  assert.deepEqual(await seenOf(shadow.cdp, '[data-metric="projected-usd-micros"]'), ["Would avoid, from shadow decisions, estimated: $0.060 with Namespace at overage rates, $0.040 at prepaid rates, on 5 m 00 s priced, 0 s not priced. Never added to the estimate."]);
  assert.equal(await run(shadow.cdp, () => document.querySelector('[data-metric="projected-usd-micros"]').dataset.value), "40000", "the recorded projection is unchanged");
  assert.deepEqual(shadow.problems, []);
  shadow.cdp.close();

  // Rate table 1 with time on a Namespace runner: the recorded 4,066 stands, named as prepaid, and
  // nothing on the page is at overage.
  const older = await open(renderReport(report({ "github-linux-x64": 58200, "namespace-linux-amd64-4x8": 61000 }, { rates: "stoop-rates/1" })).html);
  assert.deepEqual(await costsOf(older.cdp), [{ value: "9886", shown: "$0.010", state: "observed", unpriced: "0", classes: ["github-linux-x64 5820 58200", "namespace-linux-amd64-4x8 4066 61000"] }]);
  assert.deepEqual((await glanceOf(older.cdp))["cost:0"], { value: "9886", text: "$0.010" });
  assert.deepEqual(await seenOf(older.cdp, '#glance [data-glance="cost"] .gl-q'), ["Estimate at published prices, not a bill. Namespace at prepaid rates, as recorded."]);
  assert.deepEqual(await seenOf(older.cdp, '#costs [data-metric="cost-recorded-prepaid"]'), ["Namespace time here is at prepaid rates, as recorded with an earlier rate table, and has no overage figure."]);
  assert.deepEqual(await seenOf(older.cdp, "#costs .cls-sum"), ["Added up$0.009886"]);
  assert.deepEqual(older.problems, []);
  older.cdp.close();
});

test("an older cost stands as recorded and says what it assumed, and an unknown price is not a fault in the file", async () => {
  const legs = (cdp) => click(cdp, '[data-plan="all"]').then(() => seenOf(cdp, "#planner tr.planrow .runner"));
  const faults = (cdp) => run(cdp, () => [...document.querySelectorAll("#problems li")].map((li) => li.textContent));
  // Rate table 1 put the PR run's 52,000 planner ms on GitHub Linux x64, its platform's class: 5,820.
  const { cdp, problems } = await open(renderReport(historicalReport()).html);
  assert.deepEqual(await costsOf(cdp), [
    { value: "5820", shown: "$0.006", state: "partial", unpriced: "61000", classes: ["github-linux-x64 5820 58200", "not-priced unknown 61000"] },
    { value: "15774", shown: "$0.016", state: "observed", unpriced: "0", classes: ["github-linux-x64 15774 157740"] },
  ]);
  // Only the PR run has jobs that were not launched, so only its figure rests on an assumed runner.
  assert.deepEqual(await seenOf(cdp, '#glance [data-glance="cost"] .gl-q'), ["49% of time saved priced; the rest unknown. Some runners assumed.", "Estimate at published prices, not a bill."]);
  assert.deepEqual(await seenOf(cdp, '#costs [data-metric="cost-assumed"]'), ["Recorded with an earlier rate table, which assumed the runner for each job that was not launched. That part may be too high or too low. It is shown as recorded, not worked out again."]);
  assert.match(await run(cdp, () => { const d = [...document.querySelectorAll("#costs > details.how")].at(-1); d.open = true; return d.innerText; }), /Rate table: stoop-rates\/1\./);
  assert.deepEqual([...new Set(await legs(cdp))], ["GitHub-hosted Linux x64, $0.006 a minute, assumed from its platform"]);
  assert.deepEqual(problems, []);
  cdp.close();

  // Read again by a later stoop, the same legs have no runner to price: their time is not priced, and a
  // platform class with no rate in the file is nothing the file got wrong.
  const again = withRun(historicalReport(), 0, (r) => {
    r.plan.entries.forEach((e) => { e.runner_class = "github-windows-x64"; });
    r.savings.cost = costOf([classRow("github-linux-arm64", 5000, 0), classRow("github-linux-x64", 6000, 6200)], r.savings.realized_ms, r.savings.projected_ms);
  });
  again.runs.pop();
  const later = await open(renderReport(again).html);
  assert.deepEqual(await costsOf(later.cdp), [{ value: "620", shown: "$0.00062", state: "partial", unpriced: "113000", classes: ["github-linux-x64 620 6200", "not-priced unknown 113000"] }]);
  assert.deepEqual([...new Set(await legs(later.cdp))], ["Not priced"]);
  assert.equal(await run(later.cdp, () => document.querySelectorAll('[data-metric="cost-assumed"]').length), 0);
  assert.deepEqual(await faults(later.cdp), []);
  assert.deepEqual(later.problems, []);
  later.cdp.close();

  // Without the repository's visibility stoop writes no price for GitHub's runners, and the page says why.
  const hidden = withRun(pricedReport(), 0, (r) => {
    r.visibility = null;
    r.savings.cost = costOf([classRow("namespace-linux-amd64-4x8", 4000, 52000)], r.savings.realized_ms, r.savings.projected_ms);
  });
  hidden.runs.pop();
  const unseen = await open(renderReport(hidden).html);
  assert.deepEqual(await seenOf(unseen.cdp, "#costs .cls li.unpriced .cls-m"), ["1 m 07 s on runners with no known price. GitHub\u2019s price depends on whether the repository is public, which this report does not say"]);
  assert.deepEqual(await faults(unseen.cdp), []);
  assert.deepEqual(unseen.problems, []);
  unseen.cdp.close();
});

// Each run's job graph: its heading, its bar's share of the widest, the bar's parts and its counts.
const outcomesOf = (cdp) => cdp.evaluate(`(() => { const seen = ${SEEN}; return [...document.querySelectorAll("#job-outcomes .jo")].map((n) => {
  const bar = n.querySelector(".sb");
  const inner = bar.querySelector(".sb-in");
  return {
    value: n.dataset.value,
    head: seen(n.querySelector(".jo-n")),
    dashed: bar.classList.contains("unknown"),
    share: inner ? Math.round((inner.getBoundingClientRect().width / bar.getBoundingClientRect().width) * 1000) / 1000 : 0,
    parts: inner ? [...inner.children].map((i) => i.className + " " + getComputedStyle(i).flexGrow) : [],
    counts: [...n.querySelectorAll(".jo-key li")].map((li) => li.dataset.outcome + " " + [...li.children].map(seen).join(" ")),
  };
}); })()`);

test("jobs by outcome are the counts stoop recorded, drawn in jobs on one scale, and never worked out from commands", async () => {
  const queue = { value: "14", head: "Queue run: 14 jobs", dashed: false, parts: ["k-ran 2", "k-mixed 2", "k-all-skipped 7", "k-untracked 3"], counts: ["full 2 Ran in full", "mixed 2 Mixed", "stooped 7 Stooped", "not_launched 0 Not launched", "other 3 Other"] };
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(pricedReport()).html, view);
    // The Queue run saved more time but has fewer jobs, so its bar is the shorter one.
    assert.deepEqual(await outcomesOf(cdp), [
      { value: "16", head: "PR run: 16 jobs", dashed: false, share: 1, parts: ["k-ran 4", "k-mixed 1", "k-all-skipped 3", "k-omitted 1", "k-untracked 7"], counts: ["full 4 Ran in full", "mixed 1 Mixed", "stooped 3 Stooped", "not_launched 1 Not launched", "other 7 Other"] },
      { ...queue, share: 0.875 },
    ]);
    // Two of the planner's three omitted legs have no usable evidence, so the two counts differ, and it says so.
    assert.deepEqual(await seenOf(cdp, "#job-outcomes .jo-note"), ["The planner\u2019s receipts list 3 omitted jobs. Not launched counts the 1 stoop could verify."]);
    assert.deepEqual(problems, []);
    cdp.close();
  }
  // The record stands where the job list suggests otherwise: three jobs' commands all stooped here, yet
  // the file says every job ended some other way.
  const plain = await open(renderReport(withRun(pricedReport(), 0, (r) => { r.outcomes = { full: 0, stooped: 0, mixed: 0, not_launched: 0, other: 15 }; })).html);
  assert.deepEqual((await outcomesOf(plain.cdp))[0], { value: "15", head: "PR run: 15 jobs", dashed: false, share: 1, parts: ["k-untracked 15"], counts: ["full 0 Ran in full", "mixed 0 Mixed", "stooped 0 Stooped", "not_launched 0 Not launched", "other 15 Other"] });
  assert.deepEqual(await seenOf(plain.cdp, "#job-outcomes .jo-note"), ["The planner\u2019s receipts list 3 omitted jobs. Stoop could not verify any of them, so none count as not launched."]);
  assert.equal(await run(plain.cdp, () => document.querySelector('#savings .gb-outcome button[data-run="0"][data-cat="all-skipped"]').dataset.value), "3");
  assert.deepEqual(plain.problems, []);
  plain.cdp.close();
  // GitHub can list a leg that was not launched too, as skipped. That job is still counted once.
  const listed = await open(renderReport(withRun(pricedReport(), 0, (r) => { r.jobs.push({ ...r.jobs.find((j) => j.id === 113), id: 116, name: "test (5/6)", family: "test", needs: ["build", "stoop-plan"] }); })).html);
  assert.equal((await outcomesOf(listed.cdp))[0].head, "PR run: 16 jobs");
  assert.deepEqual(listed.problems, []);
  listed.cdp.close();
  // A report from before stoop counted them: not recorded, with no number and no zero.
  const missing = { value: "not-recorded", dashed: true, share: 0, parts: [], counts: [] };
  const shown = "reported before stoop counted job outcomes. Command counts cannot stand in for them, so none are shown.";
  for (const [report, expected, note] of [
    [savingsReport(), [{ ...missing, head: "PR run: not recorded" }, { ...missing, head: "Queue run: not recorded" }], `These runs were ${shown}`],
    [withRun(pricedReport(), 0, (r) => { delete r.outcomes; }), [{ ...missing, head: "PR run: not recorded" }, { ...queue, share: 1 }], `One of these runs was ${shown}`],
    [singleReport(), [{ ...missing, head: "Not recorded" }], `This run was ${shown}`],
  ]) {
    const { cdp, problems } = await open(renderReport(report).html);
    assert.deepEqual(await outcomesOf(cdp), expected);
    assert.deepEqual(await seenOf(cdp, "#job-outcomes .jo-note"), [note]);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

test("stoop's own decisions read as stooped, and only GitHub's conclusion for a job reads as skipped", async () => {
  // Every text and accessible name that says skip, outside the skip link and the two sentences that
  // explain GitHub's word, with each note, list and run shown in turn.
  const words = () => {
    const found = [];
    const own = (el) => !el.closest("#stoop-data, script, style, .skip-link");
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) if (own(n.parentElement)) found.push(n.textContent);
    for (const el of document.body.querySelectorAll("[aria-label], [title], [placeholder], [data-label]")) if (own(el)) for (const a of ["aria-label", "title", "placeholder", "data-label"]) found.push(el.getAttribute(a) ?? "");
    return found.map((s) => s.trim()).filter((s) => /skip/i.test(s) && !/skipped by GitHub|GitHub itself skipped/.test(s));
  };
  for (const make of [comparedReport, singleReport]) {
    const { cdp, problems } = await open(renderReport(make()).html);
    const said = new Set();
    const collect = async () => {
      await run(cdp, () => { for (const d of document.querySelectorAll("details")) d.open = true; });
      for (const s of await run(cdp, words)) said.add(s);
    };
    await click(cdp, '#explorer tr.jobrow[data-job="113"] button.open');
    for (const plan of ["omitted", "would", "all"]) { await click(cdp, `[data-plan="${plan}"]`); await collect(); }
    await click(cdp, '[data-filter="skip"]');
    await collect();
    assert.deepEqual([...new Set(await seenOf(cdp, "#rows tr.cmdrow .c-dec"))], ["Stooped"]);
    if (make === comparedReport) {
      await click(cdp, '.runswitch button[data-run="1"]');
      for (const cat of ["both-skip", "skip-then-ran"]) { await click(cdp, `[data-cmp="${cat}"]`); await collect(); }
    }
    assert.deepEqual([...said].sort(), ["release \u00b7 not run coverage \u00b7 skipped", "skipped"], make.name);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// The block adding the run attempts up: its total and split, its notes, each attempt's row in the
// order shown, and the sentence about how far apart they started.
const acrossOf = (cdp) => run(cdp, () => {
  const box = document.getElementById("across");
  if (!box) return null;
  const sum = box.querySelector(".across-sum");
  return {
    heading: box.querySelector("h3").textContent,
    sum: { value: sum.dataset.value, attempts: sum.dataset.attempts, least: sum.dataset.least, big: sum.querySelector(".big").textContent },
    split: [...box.querySelectorAll(".split li")].map((li) => [li.dataset.metric, li.dataset.value, li.textContent]),
    notes: [...box.querySelectorAll(".across-notes li")].map((li) => li.textContent),
    rows: [...box.querySelectorAll(".runrow")].map((r) => {
      const a = r.querySelector(".rr-who a");
      const bar = r.querySelector(".rr-bar .sb");
      const inner = bar.querySelector(".sb-in");
      return {
        run: r.dataset.run, key: r.dataset.key, value: r.dataset.value, when: r.querySelector(".rr-when").textContent, who: r.querySelector(".rr-who").textContent,
        href: a ? a.getAttribute("href") : null, target: a ? a.target : null, v: r.querySelector(".rr-v").textContent,
        shown: r.classList.contains("shown") && !r.querySelector(".rr-shown").hidden,
        ratio: inner ? Math.round((inner.getBoundingClientRect().width / bar.getBoundingClientRect().width) * 1000) / 1000 : 0,
        parts: inner ? [...inner.children].map((i) => `${i.className} ${getComputedStyle(i).flexGrow}`) : [],
        dashed: bar.classList.contains("unknown"),
      };
    }),
    span: box.querySelector(".across-span")?.textContent ?? null,
  };
});
const ISO = (s) => new Date(Date.parse("2026-11-02T09:00:00Z") + s * 1000).toISOString().replace(".000Z", "Z");
const shownRuns = (cdp) => run(cdp, () => [...document.querySelectorAll("#across .runrow")].filter((r) => r.classList.contains("shown") && !r.querySelector(".rr-shown").hidden).map((r) => r.dataset.run));

test("two runs add up once each, earliest first, each opening its own record", async () => {
  const { cdp, problems, requests } = await open(renderReport(savingsReport()).html);
  const a = await acrossOf(cdp);
  assert.equal(a.heading, "Across both run attempts");
  // 119,200 + 157,740 ms saved, a floor because the PR run has an untimed figure. The planner part is
  // the PR run's 52,000 ms and the queue run's 0; inside jobs 67,200 + 157,740 ms. The projection is
  // the queue run's 61,000 ms, shown apart and never added.
  assert.deepEqual(a.sum, { value: "276940", attempts: "2", least: "yes", big: "at least4 m 37 s4 m 37 s, 276,940 ms" });
  assert.deepEqual(a.split, [
    ["across-planner", "52000", "Jobs not launched: at least 52 s52 s, 52,000 ms"],
    ["across-post", "224940", "Commands stooped: at least 3 m 45 s3 m 45 s, 224,940 ms"],
    ["across-projected", "61000", "Would save, from shadow decisions, never added: 1 m 01 s1 m 01 s, 61,000 ms"],
  ]);
  assert.deepEqual(a.notes, [
    "Some timings are missing from the PR run. Its savings and the combined total are lower bounds.",
    "2 jobs in the Queue run were still running when it was collected; nothing they did is counted.",
    "4 planner receipts could not be verified or conflicted, and are left out.",
  ]);
  assert.deepEqual(a.rows.map(({ ratio, parts, ...r }) => r), [
    { run: "0", key: "9100000002/1", value: "119200", when: "2026-11-02 09:00:00 UTC", who: "Baseline \u00b7 PR \u00b7 run 9100000002, attempt 1", href: `https://github.com/${REPO}/actions/runs/9100000002/attempts/1`, target: "_blank", v: "at least 1 m 59 s1 m 59 s, 119,200 ms", shown: true, dashed: false },
    { run: "1", key: "9100000003/2", value: "157740", when: "2026-11-02 09:33:20 UTC", who: "Comparison \u00b7 Queue \u00b7 run 9100000003, attempt 2", href: `https://github.com/${REPO}/actions/runs/9100000003/attempts/2`, target: "_blank", v: "2 m 38 s2 m 38 s, 157,740 ms", shown: false, dashed: false },
  ]);
  // One scale for both rows: the larger fills it, the smaller in proportion; planner and inside-jobs
  // time in their own parts.
  assert.ok(Math.abs(a.rows[0].ratio - 119200 / 157740) < 0.01 && a.rows[1].ratio === 1, `bars to scale: ${a.rows.map((r) => r.ratio)}`);
  assert.deepEqual(a.rows.map((r) => r.parts), [["k-omitted 52000", "d-skip 67200"], ["d-skip 157740"]]);
  assert.equal(a.span, "Comparison started 33 m 20 s after the baseline. Only these two attempts count toward the total.");
  assert.equal(await run(cdp, () => document.querySelector('.bar nav a[href="#across"]').textContent), "Both runs");
  // Exploring a row shows that run below and marks it; the run switch moves the mark back.
  await press(cdp, '#across .runrow[data-run="1"] .go');
  assert.equal(await run(cdp, () => document.querySelector('.runswitch button[aria-pressed="true"]').dataset.run), "1");
  const placed = await run(cdp, () => document.getElementById("explorer-h").getBoundingClientRect().top - document.getElementById("bar").getBoundingClientRect().bottom);
  assert.ok(placed >= 0 && placed < 160, `the explorer opens just below the bar (${placed})`);
  assert.deepEqual(await shownRuns(cdp), ["1"]);
  await click(cdp, '.runswitch button[data-run="0"]');
  assert.deepEqual(await shownRuns(cdp), ["0"]);
  assert.deepEqual(requests.map((r) => r.url), [PAGE], "the page asked for nothing but itself");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("attempts keep the order they started in, a missing start goes last, one given twice counts once, and one run draws no series", async () => {
  // The comparison started first: it leads, and each keeps its role.
  let page = await open(renderReport(withRun(savingsReport(), 0, (r) => { r.started = ISO(4000); })).html);
  let a = await acrossOf(page.cdp);
  assert.deepEqual(a.rows.map((r) => `${r.run} ${r.who.split(" \u00b7 ")[0]}`), ["1 Comparison", "0 Baseline"]);
  assert.equal(a.span, "Baseline started 33 m 20 s after the comparison. Only these two attempts count toward the total.");
  assert.deepEqual(page.problems, []);
  page.cdp.close();
  // A start that was not recorded goes last and is said to.
  page = await open(renderReport(withRun(savingsReport(), 0, (r) => { r.started = null; })).html);
  a = await acrossOf(page.cdp);
  assert.deepEqual(a.rows.map((r) => [r.run, r.when]), [["1", "2026-11-02 09:33:20 UTC"], ["0", "start not recorded"]]);
  assert.equal(a.span, "The PR run has no recorded start, so it is listed last. Only these two attempts count toward the total.");
  assert.deepEqual(page.problems, []);
  page.cdp.close();
  // The same attempt given twice is counted once, from the record collected last.
  page = await open(renderReport(withRun(savingsReport(), 1, (r) => { r.id = 9100000002; r.attempt = 1; })).html);
  a = await acrossOf(page.cdp);
  assert.equal(a.heading, "The run attempt in this file");
  assert.deepEqual(a.sum, { value: "157740", attempts: "1", least: "no", big: "2 m 38 s2 m 38 s, 157,740 ms" });
  assert.deepEqual(a.rows.map((r) => [r.run, r.key, r.who]), [["1", "9100000002/1", "Baseline and comparison \u00b7 Queue \u00b7 run 9100000002, attempt 1"]]);
  assert.equal(a.notes[0], "Both runs in this file are run 9100000002, attempt 1, so it is counted once, from the comparison record, collected last.");
  assert.equal(a.span, null, "one attempt is no series");
  assert.deepEqual(page.problems, []);
  page.cdp.close();
  // Files from before savings records: inside-jobs time only, so the planner part and the
  // projection are not in them, and the PR run's missing figures make every sum a floor.
  page = await open(renderReport(comparisonReport()).html);
  a = await acrossOf(page.cdp);
  assert.deepEqual(a.sum, { value: "224940", attempts: "2", least: "yes", big: "at least3 m 45 s3 m 45 s, 224,940 ms" });
  assert.deepEqual(a.split.map(([metric, value]) => [metric, value]), [["across-planner", "not-in-report"], ["across-post", "224940"], ["across-projected", "not-in-report"]]);
  assert.ok(a.notes.includes("The PR run predates planner records: only its time saved inside jobs is counted.") && a.notes.includes("The Queue run predates planner records: only its time saved inside jobs is counted."), a.notes.join(" | "));
  assert.deepEqual(page.problems, []);
  page.cdp.close();
  // One run: nothing to add up and no series to draw.
  page = await open(renderReport(singleReport()).html);
  assert.deepEqual(await run(page.cdp, () => [document.getElementById("across"), document.querySelector('.bar nav a[href="#across"]'), document.querySelectorAll(".runrow").length]), [null, null, 0]);
  assert.deepEqual(page.problems, []);
  page.cdp.close();
});

test("jobs still running get a banner, count as neither failed nor ran, and names in charts stay text", async () => {
  const { cdp, problems } = await open(renderReport(savingsReport()).html);
  const banner = await run(cdp, () => [...document.querySelectorAll("#score .pending")].map((p) => [p.dataset.run, p.dataset.value, p.textContent]));
  assert.deepEqual(banner, [["1", "2", "Queue: 2 jobs were still running when this report was collected at 2026-11-02 09:44:40 UTC, including the job that wrote it. Nothing they did is counted yet."]]);
  const m = await markers(cdp);
  assert.deepEqual(m["runner-s:1"], { value: "1565", jobs: "12", of: "12" }, "runner time is from the 12 finished jobs");
  assert.deepEqual(m["reran:1"], { value: "4" });
  const ran = await run(cdp, () => {
    const row = document.querySelector('#score .tile[data-tile="ran"] .trow[data-run="1"]');
    return [row.querySelector(".ev").dataset.state, row.querySelector(".ts").textContent];
  });
  assert.equal(ran[0], "observed", "a job still running is no gap in runner time");
  assert.match(ran[1], /runner time from 12 of 12 finished jobs; 2 jobs still running/);
  const outcome = await run(cdp, () => [...document.querySelectorAll('#savings .gb-outcome button[data-cat="pending"]')].map((b) => [b.dataset.run, b.dataset.value]));
  assert.deepEqual(outcome, [["0", "0"], ["1", "2"]]);
  await click(cdp, '.runswitch button[data-run="1"]');
  const counts = [];
  for (const id of ["cat-pending", "failed", "no-skip", "gap"]) counts.push(await ledgerCount(cdp, id));
  assert.deepEqual(counts, ["2", "0", "2", "0"], "two jobs still running, neither failed, neither among the jobs that ran, neither a coverage gap");
  await click(cdp, '[data-filter="cat-pending"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["213", "214"]);
  const concl = await run(cdp, () => [...document.querySelectorAll("#rows tr.jobrow .c-concl")].map((td) => [td.textContent, td.classList.contains("bad")]).sort());
  assert.deepEqual(concl, [["in_progress", false], ["queued", false]]);
  // A workflow job named like markup is shown as text in the chart and its row, and runs nothing.
  const named = await run(cdp, (name) => {
    const row = [...document.querySelectorAll("#savings .ft-row")].find((r) => r.dataset.family === name);
    return {
      label: row && row.querySelector(".ft-name b").textContent,
      titles: row ? [...row.querySelectorAll("svg title")].map((t) => t.textContent) : [],
      scripts: document.querySelectorAll("#savings script, #score script, svg script").length,
      pwned: window.__pwned === undefined ? "no" : "yes",
    };
  }, HOSTILE_FAMILY);
  assert.deepEqual(named, { label: HOSTILE_FAMILY, titles: [`${HOSTILE_FAMILY}, PR`, `${HOSTILE_FAMILY}, Queue`], scripts: 0, pwned: "no" });
  assert.deepEqual(problems, []);
  cdp.close();
});

test("every ledger count is exact and filters the explorer to exactly that set", async () => {
  const report = singleReport();
  const { cdp, problems } = await open(renderReport(report).html);
  const commandFilters = {
    "cmd-all": () => true,
    skip: (c) => c.decision === "skip",
    "not-skipped": (c) => c.decision !== "skip",
    ran: (c) => c.decision === "run",
    early: (c) => c.decision === "early",
    unknown: (c) => c.decision === "unknown",
    fast: (c) => c.ms !== null && c.source !== "unknown" && c.ms < 1000,
    untimed: (c) => c.ms === null,
    replayed: (c) => c.replay === true,
    published: (c) => c.shared === true,
    guard: (c) => c.guard !== null,
  };
  for (const [id, pred] of Object.entries(commandFilters)) {
    const expected = commandsOf(report, 0, pred);
    await click(cdp, `[data-filter="${id}"]`);
    assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), expected, `${id} rows`);
    assert.equal(await ledgerCount(cdp, id), String(expected.length), `${id} count`);
  }
  const jobFilters = {
    "job-all": [101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115],
    "all-skipped": [102, 105, 115],
    mixed: [104, 108],
    "no-skip": [103, 106, 107, 109, 110],
    "no-commands": [101],
    gap: [108, 112, 114],
    untracked: [111],
    "not-run": [113],
    failed: [109],
    "early-jobs": [104],
    shadow: [110],
    store: [106],
    guarded: [109],
    warned: [112],
  };
  for (const [id, ids] of Object.entries(jobFilters)) {
    await click(cdp, `[data-filter="${id}"]`);
    assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ids.map(String).sort(), `${id} rows`);
    assert.equal(await ledgerCount(cdp, id), String(ids.length), `${id} count`);
  }
  await click(cdp, '[data-filter="not-skipped"]');
  await search(cdp, "no-candidate");
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), pairs([[106, 9]]), "search matches a reason class");
  await search(cdp, "");
  await click(cdp, '[data-mode="jobs"]');
  await search(cdp, "test");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["105", "106", "107", "108"], "search matches names and workflow jobs");
  await search(cdp, "0.16");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["108"], "search matches a stoop version");
  await search(cdp, "");
  await run(cdp, () => { const s = document.getElementById("sort"); s.value = "longest"; s.dispatchEvent(new Event("change")); });
  await settle(cdp);
  const order = await run(cdp, () => [...document.querySelectorAll("#rows tr.jobrow")].slice(0, 3).map((r) => r.dataset.job));
  assert.deepEqual(order, ["109", "110", "106"], "longest first");
  assert.deepEqual(problems, []);
  cdp.close();
});

test("the map, the timeline and the planner open the records they name", async () => {
  const { cdp, problems } = await open(renderReport(singleReport()).html);
  await press(cdp, '#map .node[data-family="test"]');
  assert.equal(await run(cdp, () => document.querySelector('#map .node[data-family="test"]').getAttribute("aria-pressed")), "true");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["105", "106", "107", "108"], "the explorer follows the selected workflow job");
  assert.equal(await run(cdp, () => document.querySelectorAll("#fampanel .joblist li").length), 4, "the panel lists its four jobs");
  const edges = await run(cdp, () => [...document.querySelectorAll("#map .edges path.on")].map((p) => `${p.dataset.from}>${p.dataset.to}`).sort());
  assert.deepEqual(edges, ["build>test", "test>release"], "only direct, unimplied needs are drawn");
  assert.equal(await run(cdp, () => document.querySelectorAll('#map .edges path[data-from="stoop-plan"][data-to="test"]').length), 0, "a need implied through build is left out");
  await press(cdp, '#map .node[data-family="test"]');
  assert.equal(await rowSet(cdp, "#rows tr.jobrow", ["job"]).then((r) => r.length), 15, "selecting again clears the filter");
  await click(cdp, "#map .undrawn .linkbtn");
  assert.deepEqual(await rowSet(cdp, "#rows tr.jobrow", ["job"]), ["115"], "jobs without a workflow job can be listed");
  await click(cdp, '#fampanel .go:last-child');

  await press(cdp, '#timeline .tbar[data-job="109"]');
  const record = await run(cdp, () => {
    const d = document.querySelector('#explorer tr.detail[data-job="109"]');
    return d && {
      failed: d.querySelector('[data-counter="failed"] dd').textContent,
      guard: [...d.querySelectorAll("dt")].map((x) => x.textContent).filter((t) => t.includes("env-file")),
      total: d.querySelector(".denom").getAttribute("aria-label"),
      open: document.querySelector('#explorer tr.jobrow[data-job="109"] button.open').getAttribute("aria-expanded"),
      focused: document.activeElement === document.querySelector('#explorer tr.jobrow[data-job="109"] button.open'),
    };
  });
  assert.ok(record, "the bar opened its job's record");
  assert.equal(record.failed, "1");
  assert.deepEqual(record.guard, ["output \u00b7 env-file"]);
  assert.match(record.total, /^Command total 1 m 01 s: 1 m 01 s measured, 0 ms derived, 0 ms not allocated/);
  assert.equal(record.open, "true");
  assert.ok(record.focused, "focus moves to the opened row");

  await click(cdp, '#timeline .tbar[data-job="106"]');
  const unallocated = await run(cdp, () => document.querySelector('#explorer tr.detail[data-job="106"] .denom').getAttribute("aria-label"));
  assert.match(unallocated, /0 ms measured, 0 ms derived, 30\.00 s not allocated/, "a multi-command total is never split between commands");
  await click(cdp, '#timeline .tbar[data-job="107"]');
  const derived = await run(cdp, () => document.querySelector('#explorer tr.detail[data-job="107"] .denom').getAttribute("aria-label"));
  assert.match(derived, /20\.00 s measured, 8\.00 s derived, 0 ms not allocated/);

  const planned = {};
  for (const cat of ["omitted", "conflict", "would", "run", "all"]) {
    await click(cdp, `[data-plan="${cat}"]`);
    planned[cat] = await rowSet(cdp, "#planner tr.planrow", ["name"]);
  }
  assert.deepEqual(planned.omitted, ["release", "test (5/6)", "test (6/6)"]);
  assert.deepEqual(planned.conflict, ["build"]);
  assert.deepEqual(planned.would, []);
  assert.deepEqual(planned.run, ["e2e", "test (1/6)"]);
  assert.equal(planned.all.length, 6);
  await click(cdp, '[data-plan="conflict"]');
  await press(cdp, "#planner tr.planrow .linkbtn");
  assert.ok(await run(cdp, () => Boolean(document.querySelector('#explorer tr.detail[data-job="104"]'))), "a conflicting receipt opens the job that ran");
  const post = await run(cdp, () => [...document.querySelectorAll("#planner .postlaunch .linkbtn")].map((b) => b.textContent).sort());
  assert.deepEqual(post, ["cleanup", "lint", "test (1/6)"], "started-then-skipped jobs are listed apart from planner omissions");
  assert.deepEqual(problems, []);
  cdp.close();
});

// The Evidence cell of each planner leg shown: its lines as they are read, its marked steps and its links.
const evidenceOf = async (cdp, plan) => {
  await click(cdp, `[data-plan="${plan}"]`);
  return run(cdp, () => Object.fromEntries([...document.querySelectorAll("#planner tr.planrow")].map((r) => {
    const cell = r.querySelector(".c-ev");
    return [r.dataset.key, { lines: cell.innerText.replace(/\u00a0/g, " ").split("\n").filter(Boolean), steps: [...cell.querySelectorAll("[data-step]")].map((s) => s.dataset.step), hrefs: [...cell.querySelectorAll("a")].map((a) => a.getAttribute("href")) }];
  })));
};
const citesOf = (cdp) => run(cdp, () => document.querySelector("#planner .cites")?.innerText.split("\n").filter(Boolean) ?? null);
const UNVERIFIED = ["Job log, run 9100000001", "Cites a replay, but stoop could not verify this leg, so nothing is counted for it."];
const actions = (path) => `https://github.com/${REPO}/actions/runs/${path}`;

test("a leg proven by a replay names the replay job and each original recording once, and one stoop withheld claims neither", async () => {
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(replayReport()).html, view);
    const legs = await evidenceOf(cdp, "omitted");
    // The note above the table is the key to the two marks beside the evidence.
    assert.deepEqual(await citesOf(cdp), ["2 legs here rest on a replay.", "Replay job log: an earlier job replayed a saved result and did not run the command again.", "Original recording: the run that did the work. Its recorded time is counted once."]);
    // Both commands of leg-5 replayed the one recording: two commands, and the run is named once.
    assert.deepEqual(legs["leg-5"], {
      lines: ["Replay job log, run 9100000001", "2 of 2 commands were replayed, not run again", "Original recording: run 9099999990, attempt 1"],
      steps: ["replay", "original"], hrefs: [actions("9100000001/job/9200000005"), actions("9099999990/attempts/1")],
    });
    // Two of leg-6's three commands replayed, from two recordings.
    assert.deepEqual(legs["leg-6"], {
      lines: ["Replay job log, run 9100000001", "2 of 3 commands were replayed, not run again", "Original recordings:", "run 9099999990, attempt 1, 1 command", "run 9099999984, attempt 3, 1 command"],
      steps: ["replay", "original"], hrefs: [actions("9100000001/job/9200000006"), actions("9099999990/attempts/1"), actions("9099999984/attempts/3")],
    });
    // A leg proven by the job that did the work reads as it always has.
    assert.deepEqual(legs["leg-d"], { lines: ["Original job log, run 9100000001"], steps: [], hrefs: [actions("9100000001/job/9200000007")] });
    // Stoop withheld leg-p, which it could not verify, and leg-b, as a job named build started. Each keeps
    // its link, claims no replay, and is not passed off as the original job's log.
    assert.deepEqual(legs["leg-p"], { lines: UNVERIFIED, steps: [], hrefs: [actions("9100000001/job/9200000008")] });
    assert.deepEqual((await evidenceOf(cdp, "conflict"))["leg-b"], { lines: ["Job log, run 9100000001", "Cites a replay, but a job with this name started, so nothing is counted for it."], steps: [], hrefs: [actions("9100000001/job/9200000004")] });
    assert.equal(await citesOf(cdp), null, "no key where no replay is claimed");
    // The three verified legs' recorded times, 52,000 + 15,000 + 3,000 ms, once each.
    assert.equal((await markers(cdp))["planner-ms:0"].value, "70000");
    // A shadow planner left nothing out, and its leg says so.
    await click(cdp, '.runswitch button[data-run="1"]');
    const shadow = await evidenceOf(cdp, "would");
    assert.deepEqual(shadow["leg-e"], {
      lines: ["Replay job log, run 9100000001", "Its command was replayed, not run again. Shadow only: nothing was left out", "Original recording: run 9099999990, attempt 1"],
      steps: ["replay", "original"], hrefs: [actions("9100000001/job/9200000010"), actions("9099999990/attempts/1")],
    });
    assert.deepEqual((await citesOf(cdp)).filter((_, i) => i !== 1), ["1 leg here rests on a replay.", "Original recording: the run that did the work. Shadow mode left nothing out, so no time is counted."]);
    assert.deepEqual(problems, []);
    cdp.close();
  }
  // Commands recorded in five runs: three are listed, and the rest wait behind a count.
  const many = await open(renderReport(withRun(replayReport(), 0, (r) => {
    const leg = r.plan.entries.find((e) => e.key === "leg-6");
    leg.commands = [1, 2, 3, 4, 5].map((n) => ({ key: key(200 + n), ms: 3000 }));
    leg.reused = [1, 2, 3, 4, 5].map((n) => `90000000${n}0/1`);
  })).html);
  const five = (await evidenceOf(many.cdp, "omitted"))["leg-6"];
  assert.deepEqual(five.lines.slice(1), ["5 of 5 commands were replayed, not run again", "Original recordings:", ...[1, 2, 3].map((n) => `run 90000000${n}0, attempt 1, 1 command`), "2 more"]);
  assert.equal(five.hrefs.length, 6, "the replay job and all five recordings are linked");
  assert.deepEqual(many.problems, []);
  many.cdp.close();
});

test("a replay is never claimed where the run contradicts it, stoop held the leg apart, or only a saved label says so", async () => {
  const { cdp, problems } = await open(renderReport(withRun(replayReport(), 0, (r) => {
    const [five, six] = ["leg-5", "leg-6"].map((k) => r.plan.entries.find((e) => e.key === k));
    // A job with leg-5's name started after all.
    r.jobs.find((j) => j.id === 107).name = five.name;
    // A label saved in a file is not evidence of anything, and a rerun keeps the legs it could not tie to it apart.
    delete six.reused;
    Object.assign(six, { reuse_withheld: true, log_label: "Verified by hand" });
    r.plan.unverified_entries = [{ ...six, name: "test (held)", key: "leg-held" }];
  })).html);
  const legs = await evidenceOf(cdp, "all");
  assert.deepEqual([legs["leg-5"].steps, legs["leg-5"].lines], [[], ["Job log, run 9100000001", "Cites a replay, but a job with this name started, so nothing is counted for it."]]);
  assert.deepEqual([legs["leg-6"].steps, legs["leg-6"].lines], [[], UNVERIFIED]);
  assert.equal(await citesOf(cdp), null);
  assert.doesNotMatch(await run(cdp, () => document.body.innerText), /leg-held|test \(held\)|Verified by hand/);
  assert.deepEqual(problems, []);
  cdp.close();
  // A shadow leg stoop withheld is held to the same words.
  const shadow = await open(renderReport(withRun(replayReport(), 1, (r) => {
    const leg = r.plan.entries.find((e) => e.key === "leg-e");
    delete leg.reused;
    leg.reuse_withheld = true;
  })).html);
  await click(shadow.cdp, '.runswitch button[data-run="1"]');
  assert.deepEqual((await evidenceOf(shadow.cdp, "would"))["leg-e"], { lines: UNVERIFIED, steps: [], hrefs: [actions("9100000001/job/9200000010")] });
  assert.deepEqual(shadow.problems, []);
  shadow.cdp.close();
});

test("Saved comes to electricity, emissions and a driving distance, worked in the open, and to nothing where nothing was saved", async () => {
  const worth = (cdp) => cdp.evaluate(`(() => { const seen = ${SEEN}; return [...document.querySelectorAll("#worth .worth-run")].map((n) => [n.dataset.value, ...[...n.querySelectorAll(".worth-say, .worth-run > .cls-x, li > *")].map(seen)]); })()`);
  for (const view of [DESKTOP, MOBILE]) {
    const { cdp, problems } = await open(renderReport(replayReport()).html, view);
    // 76,434 ms is 0.0212 h: 0.115 Wh, 0.0527 g and 0.7 of a foot. 157,740 ms is 0.0438 h: 0.237 Wh, 0.109 g and 1.4 feet.
    assert.deepEqual(await worth(cdp), [
      ["76434", "Less than the tailpipe emissions of driving one foot in a typical car.", "0.0527 g CO2e \u00f7 400 g CO2 per mile, US EPA average",
        "Electricity", "about 0.11 Wh", "0.0212 h saved \u00d7 5.4 W", "Emissions", "about 0.053 g CO2e", "0.115 Wh \u00d7 460 g CO2e per kWh"],
      ["157740", "Roughly the tailpipe emissions of driving 1.4 feet in a typical car.", "0.109 g CO2e \u00f7 400 g CO2 per mile, US EPA average",
        "Electricity", "about 0.24 Wh", "0.0438 h saved \u00d7 5.4 W", "Emissions", "about 0.11 g CO2e", "0.237 Wh \u00d7 460 g CO2e per kWh"],
    ]);
    // The averages are named with their sources, as text: the report links nowhere new.
    const how = await run(cdp, () => { const d = document.querySelector("#worth details.how"); const closed = !d.open; d.open = true; return { closed, text: d.innerText, links: document.querySelectorAll("#worth a").length }; });
    assert.ok(how.closed);
    assert.equal(how.links, 0);
    for (const said of [/Cloud Carbon Footprint/, /Our World in Data/, /US EPA, Greenhouse Gas Emissions from a Typical Passenger Vehicle/, /averages, not a meter reading/]) assert.match(how.text, said);
    assert.deepEqual(problems, []);
    cdp.close();
  }
  const only = (comparison, saved) => withRun({ ...comparedReport(), runs: comparedReport().runs.slice(0, 1) }, 0, (r) => {
    r.comparison = comparison;
    Object.assign(r.savings, { realized_ms: saved, planner_ms: 0, post_launch_ms: saved, projected_ms: 0, cost: null });
  });
  const saving = (ms) => only({ without_ms: ms + 1000, with_ms: 1000, matched: 2, unmatched: 0 }, ms);
  const distance = (far) => `Roughly the tailpipe emissions of driving ${far} in a typical car.`;
  for (const [report, value, say, electricity, emissions] of [
    // A positive figure too small to show is never zero.
    [saving(1), "1", "Less than the tailpipe emissions of driving one foot in a typical car.", "under 0.01 Wh", "under 0.01 g CO2e"],
    [saving(3600000), "3600000", distance("33 feet"), "about 5.4 Wh", "about 2.5 g CO2e"],
    // 200 h is 1.08 kWh, 497 g and 1.24 miles. 483.1 h is 1.2 kg, the three miles of the EPA's figure.
    [saving(720000000), "720000000", distance("1.2 miles"), "about 1.1 kWh", "about 500 g CO2e"],
    [saving(1739130435), "1739130435", distance("3 miles"), "about 2.6 kWh", "about 1.2 kg CO2e"],
  ]) {
    const { cdp } = await open(renderReport(report).html, MOBILE);
    const [[ms, sentence, , , watts, , , mass]] = await worth(cdp);
    assert.deepEqual([ms, sentence, watts, mass], [value, say, electricity, emissions]);
    cdp.close();
  }
  for (const [report, why] of [
    [only({ without_ms: 1000, with_ms: 1000, matched: 2, unmatched: 0 }, 0), "Full and Ran match, so there is no saving to convert"],
    [only({ without_ms: 0, with_ms: 0, matched: 0, unmatched: 3 }, 0), "no command had both times"],
    // Time saved without pairs, and a shadow projection, are not Saved.
    [savingsReport(), "this report has no Full and Ran times"],
  ]) {
    const { cdp } = await open(renderReport(report).html);
    for (const col of await worth(cdp)) assert.deepEqual(col, ["no-estimate", `No estimate: ${why}.`]);
    cdp.close();
  }
});

test("a comparison matches only scope and key pairs unique in both runs", async () => {
  const report = comparisonReport();
  const { cdp, problems } = await open(renderReport(report).html);
  const later = pairs([[103, 3], [104, 4], [106, 9], [107, 11], [107, 12]]);
  await click(cdp, '[data-filter="later"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), later, "baseline commands skipped later");
  await click(cdp, '[data-filter="fast-later"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), pairs([[103, 3]]), "under 1 s, then skipped");
  await click(cdp, '[data-filter="skip"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), commandsOf(report, 0, (c) => c.decision === "skip"), "skips in the PR run");

  await press(cdp, '.runswitch button[data-run="1"]');
  assert.equal(await run(cdp, () => document.querySelector(".ledger .cap").textContent), "Counts for the Queue run");
  await click(cdp, '[data-filter="later"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), pairs([[203, 3], [204, 4], [206, 9], [207, 11], [207, 12]]), "the same matches from the later run");
  await click(cdp, '[data-filter="skip"]');
  assert.deepEqual(await rowSet(cdp, "#rows tr.cmdrow", ["job", "key"]), commandsOf(report, 1, (c) => c.decision === "skip"), "skips in the queue run");
  assert.equal(await run(cdp, () => document.querySelector("#planner .planstate .word").textContent), "Shadow");
  assert.equal(await run(cdp, () => document.querySelector('[data-plan="would"] b').textContent), "2");

  const groups = {};
  for (const cat of ["later", "fast", "both-skip", "both-ran", "skip-then-ran", "only-a", "only-b", "ambiguous", "no-scope"]) {
    await click(cdp, `[data-cmp="${cat}"]`);
    groups[cat] = await rowSet(cdp, "#compare tr.cmprow", ["key"]);
  }
  const keys = (...ns) => ns.map(key).sort();
  assert.deepEqual(groups.later, keys(3, 4, 9, 11, 12));
  assert.deepEqual(groups.fast, keys(3));
  assert.deepEqual(groups["both-skip"], keys(1, 2, 5, 7, 8));
  assert.deepEqual(groups["both-ran"], keys(6, 10, 14));
  assert.deepEqual(groups["skip-then-ran"], []);
  assert.deepEqual(groups["only-a"], keys(15, 17, 18, 19));
  assert.deepEqual(groups["only-b"], keys(20));
  assert.deepEqual(groups.ambiguous, keys(13), "a key that repeats within a run is not compared");
  assert.deepEqual(groups["no-scope"], keys(16, 16), "a command without a scope is not compared");
  const between = await run(cdp, () => { const p = document.querySelector("#score .between"); return [p.dataset.value, p.querySelector("b").textContent]; });
  assert.deepEqual(between, ["5", "5 commands"]);
  const text = await run(cdp, () => document.body.innerText);
  assert.match(text, /does not show which pass the Queue run used/);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("missing evidence reads as unknown, never as zero or clear", async () => {
  const { cdp, problems } = await open(renderReport(missingReport()).html);
  assert.deepEqual(problems, []);
  const page = await run(cdp, () => ({
    notes: [...document.querySelectorAll("#problems li")].map((li) => li.textContent),
    states: [...document.querySelectorAll("#score .tile .ev")].map((e) => e.dataset.state),
    planner: document.querySelector("#planner .planstate .word").textContent,
    timeline: document.querySelector("#timeline .empty")?.textContent ?? null,
    times: [...document.querySelectorAll("#rows tr.jobrow .c-time")].map((td) => td.textContent),
    jobs: [...document.querySelectorAll("#rows tr.jobrow")].map((r) => r.dataset.job).sort(),
    elapsed: [...document.querySelectorAll("#timeline .stat b")].map((b) => b.textContent),
  }));
  for (const expected of [/timestamp that is not ISO UTC/, /without a valid ID and name was left out/, /appears more than once/, /command time without a source/]) {
    assert.ok(page.notes.some((n) => expected.test(n)), `notes report ${expected}`);
  }
  assert.deepEqual(page.jobs, ["301", "302", "303"], "the invalid and duplicate records are left out");
  assert.deepEqual(page.times, ["unknown", "unknown", "unknown"], "unknown durations are not zero");
  assert.deepEqual(page.elapsed.slice(0, 2), ["unknown", "unknown"]);
  assert.equal(page.planner, "Unknown");
  assert.equal(page.states[2], "none");
  assert.match(page.timeline, /No job has both a start and a finish time/);
  cdp.close();
});

test("a file that cannot be read says so and shows nothing else", async () => {
  const cases = [
    [{ raw: "{" }, null, /missing or is not valid JSON/],
    [{}, { schema: "other/1", repo: REPO, runs: [] }, /not a stoop\.ci\.report\/1 report/],
    [{}, { schema: "stoop.ci.report/1", repo: "../x", runs: [] }, /valid OWNER\/REPO/],
    [{}, { schema: "stoop.ci.report/1", repo: REPO, runs: [] }, /one or two runs/],
    [{}, { schema: "stoop.ci.report/1", repo: REPO, runs: [{ id: -1, attempt: 1 }] }, /no valid run ID/],
    // A savings record, a coverage value or a planner leg's commands that stoop would not write.
    ...[
      (s) => ({ ...s, realized_ms: s.realized_ms + 1 }),
      (s) => ({ ...s, planner_ms: -1, realized_ms: s.post_launch_ms - 1 }),
      (s) => ({ ...s, projected_ms: 1.5 }),
      (s) => ({ ...s, unknown: "1" }),
      ({ conflicts, ...s }) => s,
      () => [1],
    ].map((edit) => [{}, withRun(savingsReport(), 0, (r) => { r.savings = edit(r.savings); }), /savings record stoop would not write/]),
    [{}, withRun(pricedReport(), 0, (r) => { r.jobs[1].observed_runner_class = "namespace-linux-amd64-8x16"; }), /Job 102 has conflicting runner classes/],
    [{}, withRun(savingsReport(), 0, (r) => { r.jobs[1].coverage = "bogus"; }), /Job 102 has a coverage value stoop does not write/],
    [{}, withRun(savingsReport(), 1, (r) => { r.jobs[12].coverage = undefined; }), /Job 213 has a coverage value stoop does not write/],
    ...[
      (e) => ({ ...e, would_skip: false, decision: "run" }),
      (e) => ({ ...e, commands: { key: key(21), ms: 1 } }),
      (e) => ({ ...e, commands: Array.from({ length: 257 }, (_, n) => ({ key: key(1000 + n), ms: 1 })) }),
      (e) => ({ ...e, commands: [{ key: "has space", ms: 1 }] }),
      (e) => ({ ...e, commands: [{ key: key(21), ms: 1 }, { key: key(21), ms: 2 }] }),
      (e) => ({ ...e, commands: [{ key: key(21), ms: 1.5 }] }),
      (e) => ({ ...e, commands: [{ key: key(21), ms: -1 }] }),
      (e) => ({ ...e, commands: [{ key: key(21) }] }),
    ].map((edit) => [{}, withRun(savingsReport(), 0, (r) => { r.plan.entries[0] = edit(r.plan.entries[0]); }), /planner decision lists commands stoop would not write/]),
    // Original recordings stoop would not cite, or cites where no replay can be. No address is built from them.
    ...[
      // Another shape, a number past the ones a page can hold exactly, or the run being reported.
      { reused: null }, { reused: [] }, { reused: [1] }, { reused: ["0/1"] }, { reused: ["01/1"] }, { reused: ["1/1/2"] }, { reused: [HOSTILE] }, { reused: ["9007199254740993/1"] }, { reused: ["9100000002/1"] },
      // More of them than the leg has commands to replay, or no commands at all.
      { reused: ["1/1", "2/1", "3/1"] }, { commands: null }, { commands: [] },
      // Withheld and cited at once, or withheld in a word stoop does not use.
      { reuse_withheld: true }, { reused: undefined, reuse_withheld: false },
      // A leg no proof left out, and a log that is not an earlier job's in this repository.
      { decision: "run" }, { reason: "changed input" },
      { log: null }, { log: "https://evil.example/actions/runs/1/job/2" }, { log: `${REPLAY.log}?x=1` }, { log: "https://github.com/example/other/actions/runs/1/job/2" }, { log: actions("9100000002/job/104") },
    ].map((over) => [{}, withRun(replayReport(), 0, (r) => { const i = r.plan.entries.findIndex((e) => e.key === "leg-5"); r.plan.entries[i] = { ...r.plan.entries[i], ...over }; }), /planner decision cites recordings stoop would not write/]),
    [{}, withRun(replayReport(), 1, (r) => { r.plan.entries.find((e) => e.key === "leg-e").decision = "skip"; }), /planner decision cites recordings stoop would not write/],
    // A runner cost stoop would not write: the page never repairs or re-prices it.
    ...[
      (c) => ({ ...c, rates: "stoop-rates/0" }),
      (c) => ({ ...c, rates: undefined }),
      (c) => ({ ...c, usd_micros: c.usd_micros + 1 }),
      (c) => ({ ...c, usd_micros: -1 }),
      (c) => ({ ...c, usd_micros: "4086" }),
      (c) => ({ ...c, priced_ms: c.priced_ms + 1 }),
      (c) => ({ ...c, unpriced_ms: c.unpriced_ms - 1 }),
      (c) => ({ ...c, projected_unpriced_ms: 1 }),
      (c) => ({ ...c, classes: undefined }),
      (c) => ({ ...c, classes: [...c.classes].reverse() }),
      (c) => ({ ...c, classes: [c.classes[1], c.classes[1], c.classes[2]] }),
      (c) => ({ ...c, classes: c.classes.map((x, i) => (i === 1 ? { ...x, usd_micros: x.usd_micros + 1 } : x)), usd_micros: c.usd_micros + 1 }),
      (c) => ({ ...c, classes: c.classes.map((x, i) => (i === 2 ? { ...x, usd_micros_per_minute: 700000, usd_micros: Math.floor((x.realized_ms * 700000) / 60000) } : x)) }),
      (c) => ({ ...c, classes: c.classes.map((x, i) => (i === 1 ? { ...x, class: "GitHub Linux" } : x)) }),
      (c) => ({ ...c, classes: c.classes.map((x, i) => (i === 1 ? { ...x, name: "" } : x)) }),
      () => "free",
    ].map((edit) => [{}, withRun(pricedReport(), 0, (r) => { r.savings.cost = edit(r.savings.cost); }), /savings record stoop would not write/]),
    // Job outcomes stoop would not write, or that disagree with the job list. One listed job did not run
    // here and one was not launched, so one row may give way to it: a second may not.
    ...[
      (o) => ({ ...o, extra: 1 }),
      ({ other, ...o }) => o,
      (o) => ({ ...o, full: -1, other: o.other + 5 }),
      (o) => ({ ...o, full: 3.5, other: o.other + 0.5 }),
      (o) => ({ ...o, stooped: "3" }),
      (o) => ({ ...o, mixed: null }),
      (o) => ({ ...o, other: o.other + 1 }),
      (o) => ({ ...o, other: o.other - 2 }),
      (o) => ({ ...o, not_launched: 0, other: o.other - 1 }),
      () => [4, 1, 3, 1, 7],
    ].map((edit) => [{}, withRun(pricedReport(), 0, (r) => { r.outcomes = edit(r.outcomes); }), /job outcomes stoop would not write/]),
    // A comparison or a command pair stoop would not write: refused, never repaired or read as zero.
    ...[
      (c) => ({ ...c, extra: 1 }),
      ({ unmatched, ...c }) => c,
      (c) => ({ ...c, matched: 0 }),
      (c) => ({ ...c, with_ms: -1 }),
      (c) => ({ ...c, without_ms: "100496" }),
      (c) => ({ ...c, without_ms: 4320000000001 }),
      (c) => ({ ...c, unmatched: 1000001 }),
      (c) => ({ ...c, with_ms: c.without_ms + 1 }),
      () => [1],
    ].map((edit) => [{}, withRun(comparedReport(), 0, (r) => { r.comparison = edit(r.comparison); }), /comparison stoop would not write/]),
    // Saved must be Full minus Ran: a savings record that disagrees is refused, not reconciled here.
    [{}, withRun(comparedReport(), 0, (r) => { r.comparison.with_ms -= 1; }), /savings record that is not Full minus Ran/],
    // Full and Ran under stoop's rule, by command: job 102 key 1 stooped, job 103 key 3 ran,
    // job 104 key 6 exited. A stooped command with wrapper time on the Ran side is the earlier meaning.
    ...[
      [102, 0, (c) => { delete c.with_ms; }],
      [102, 0, (c) => { c.with_ms = null; }],
      [102, 0, (c) => { c.without_ms = -5; }],
      [102, 0, (c) => { c.with_ms = 1.5; }],
      [102, 0, (c) => { c.without_ms = 4320000000001; }],
      [102, 0, (c) => { c.with_ms = 25; }],
      [103, 0, (c) => { c.with_ms = 800; }],
      [104, 2, (c) => { c.with_ms = 3000; }],
      [102, 0, (c) => { c.decision = "unknown"; }],
    ].map(([job, i, edit]) => [{}, withRun(comparedReport(), 0, (r) => { edit(r.jobs.find((j) => j.id === job).commands[i]); }), /Full and Ran times stoop would not write/]),
  ];
  for (const [options, data, message] of cases) {
    const { cdp, problems } = await open(renderReport(data, options).html);
    const page = await run(cdp, () => ({
      heading: document.querySelector("h1").textContent,
      say: document.querySelector("#identity .say").textContent,
      bar: document.getElementById("bar").hidden,
      shown: [...document.querySelectorAll("main > section")].filter((s) => !s.hidden).length,
      nulls: document.body.innerText.includes("null"),
    }));
    assert.equal(page.heading, "This report cannot be read");
    assert.match(page.say, message);
    assert.equal(page.bar, true);
    assert.equal(page.shown, 0);
    assert.equal(page.nulls, false);
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// SVG chart text is laid out by hand, so measure it: in the time charts a row's label and value
// must not meet and must stay inside the chart; in the workflow job charts a value must sit right
// of its bar's track and inside the chart. How far a glyph inks past its advance depends on the
// platform's rasterizer: a synthesized slant passed on macOS and left the chart on Linux. So chart
// text must also be upright, the only faces the report embeds, and a value must end at least 1px
// inside its chart, which macOS measures the same way Linux does.
function chartFit() {
  const bad = [];
  const box = (el) => el.getBoundingClientRect();
  for (const g of document.querySelectorAll("svg.tc g.tc-r, svg.fc g.fl")) {
    const svg = box(g.ownerSVGElement);
    if (!svg.width) continue;
    const texts = [...g.querySelectorAll("text")];
    const value = texts.at(-1);
    if (!value) continue;
    const v = box(value);
    const where = `${g.ownerSVGElement.getAttribute("class")} ${g.dataset.run}/${g.dataset.kind}: ${value.textContent}`;
    if (v.right > svg.right + 0.5 || v.left < svg.left - 0.5) bad.push(`${where} leaves its chart`);
    if (svg.right - v.right < 1) bad.push(`${where} ends less than 1px inside its chart`);
    for (const t of texts) if (getComputedStyle(t).fontStyle !== "normal") bad.push(`${where}: "${t.textContent}" is slanted, and the report embeds upright faces only`);
    const before = g.classList.contains("tc-r") ? texts[0] : g.querySelector(".fl-t, .fl-f");
    if (before && before !== value && box(before).right + 2 > v.left) bad.push(`${where} meets ${before.textContent || "its bar"}`);
  }
  return bad;
}

// No page-level sideways scroll, nothing past the viewport outside the map's own scroller, no
// clipped text, and text contrast of at least 4.5:1 (3:1 for large text) against its background.
function measure() {
  const vw = document.documentElement.clientWidth;
  // The map and wide tables scroll inside their own boxes; those boxes are measured, their contents are not.
  const skip = (el) => el.parentElement?.closest(".mapwrap, .hscroll") || el.closest(".skip-link, .sr, [hidden], svg, .tip");
  const visible = (el) => { const cs = getComputedStyle(el); return cs.display !== "none" && cs.visibility !== "hidden" && el.getClientRects().length > 0; };
  const offenders = [];
  const clipped = [];
  const contrast = [];
  const parse = (c) => { const m = /rgba?\(([^)]+)\)/.exec(c); const [r, g, b, a = 1] = m[1].split(/[\s,/]+/).filter(Boolean).map(Number); return { r, g, b, a }; };
  const lum = ({ r, g, b }) => [r, g, b].map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
  const background = (el) => {
    for (let e = el; e; e = e.parentElement) { const c = parse(getComputedStyle(e).backgroundColor); if (c.a > 0.5) return c; }
    return parse(getComputedStyle(document.documentElement).backgroundColor);
  };
  for (const el of document.querySelectorAll("body *")) {
    if (skip(el) || !visible(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width && (r.right > vw + 0.5 || r.left < -0.5)) offenders.push(`${el.tagName}.${el.className} ${Math.round(r.left)}..${Math.round(r.right)}`);
    const cs = getComputedStyle(el);
    if ((cs.overflowX === "hidden" || cs.overflowX === "clip") && cs.textOverflow !== "ellipsis" && el.scrollWidth > el.clientWidth + 1 && !el.matches(".ledge, .mapwrap")) clipped.push(`${el.tagName}.${el.className}`);
    const own = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (own) {
      const fg = parse(cs.color);
      const bg = background(el);
      const [hi, lo] = [lum(fg), lum(bg)].sort((a, b) => b - a);
      const ratio = (hi + 0.05) / (lo + 0.05);
      const size = parseFloat(cs.fontSize);
      const large = size >= 24 || (size >= 18.66 && Number(cs.fontWeight) >= 600);
      if (ratio < (large ? 3 : 4.5)) contrast.push(`${el.tagName}.${el.className} "${el.textContent.trim().slice(0, 30)}" ${ratio.toFixed(2)}`);
    }
  }
  return { scrollWidth: document.documentElement.scrollWidth, vw, offenders: offenders.slice(0, 10), clipped: clipped.slice(0, 10), contrast: contrast.slice(0, 10) };
}

// Bars whose fill is shorter than the track it lies in: a stripe that reads as half a bar.
function thinFills() {
  const tall = (el) => el.getBoundingClientRect().height;
  const thin = [];
  for (const [fill, track] of [[".vs-f", ".vs-t"], [".gb-f", ".gb-t"], [".sb-in > i", ".sb"], [".tc-f", ".tc-t"], [".fl-f", ".fl-t"]]) {
    for (const f of document.querySelectorAll(fill)) {
      const t = f.closest(track) ?? f.parentElement.querySelector(track);
      if (tall(f) < tall(t) - 0.5) thin.push(`${f.getAttribute("class")} ${tall(f)} of ${tall(t)}`);
    }
  }
  return thin;
}

// A report whose every time runs `by` times as long, each moment that much further from the first, and
// each price worked out again at its own rate, so the page still takes it.
function stretch(report, by) {
  const each = (o, f) => { for (const [k, v] of Object.entries(o)) { if (v && typeof v === "object") each(v, f); else f(o, k, v); } };
  const moment = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v);
  let first = Infinity;
  each(report, (o, k, v) => { if (moment(v)) first = Math.min(first, Date.parse(v)); });
  each(report, (o, k, v) => {
    if (moment(v)) o[k] = new Date(first + (Date.parse(v) - first) * by).toISOString().replace(".000Z", "Z");
    else if (typeof v === "number" && /(^|_)ms$/.test(k)) o[k] = v * by;
  });
  for (const { savings } of report.runs) {
    const cost = savings?.cost;
    if (!cost) continue;
    for (const c of cost.classes) c.usd_micros = Number((BigInt(c.realized_ms) * BigInt(c.usd_micros_per_minute)) / 60000n);
    cost.usd_micros = cost.classes.reduce((a, c) => a + c.usd_micros, 0);
  }
  return report;
}

test("an hour and over reads in mixed units, rounded down to the minute, and a shorter time keeps its precision", async () => {
  const EDGES = {
    812: "812 ms", 59400: "59.40 s", 60000: "1 m 00 s", 3599999: "59 m 59 s", 3600000: "1h", 3661000: "1h, 1m", 86399999: "23h, 59m", 86400000: "1d",
    604800000: "1w", 3364800000: "5w, 3d, 22h, 40m", 3364859999: "5w, 3d, 22h, 40m", 31535999999: "52w, 23h, 59m", 31536000000: "1y", 45446459999: "1y, 23w",
  };
  const report = withRun(singleReport(), 0, (r) => {
    const job = r.jobs.find((j) => j.id === 107);
    job.commands = Object.keys(EDGES).map((ms, i) => ({ ...job.commands[0], key: key(900 + i), decision: "run", ms: Number(ms), source: "measured" }));
  });
  const { cdp, problems } = await open(renderReport(report).html);
  await click(cdp, '[data-filter="cmd-all"]');
  const shown = await run(cdp, (keys) => keys.map((k) => document.querySelector(`#rows tr.cmdrow[data-key="${k}"] .c-time`).firstChild.textContent), Object.keys(EDGES).map((_, i) => key(900 + i)));
  assert.deepEqual(Object.fromEntries(Object.keys(EDGES).map((ms, i) => [ms, shown[i]])), EDGES);
  assert.deepEqual(problems, []);
  cdp.close();
});

test("times of weeks fit beside their bars, and bars on one scale keep one length", async () => {
  const wide = (width) => ({ width, height: 900, mobile: false });
  // 58,434 ms of Saved, 57,583 times over, is the 934 h 40 m a badge once showed. Its commands' time is then real
  // and its run's is not, since no run lasts two years. At 7 and 300 times the run takes under two hours and then
  // three days, and half of its timeline's labels are of two units.
  for (const [make, by] of [[comparedReport, 57583], [savingsReport, 57583], [comparedReport, 300], [comparedReport, 7], [comparedReport, 1]]) {
    const { html } = renderReport(stretch(make(), by));
    for (const view of [DESKTOP, LAPTOP, wide(1024), wide(800), MOBILE, NARROW]) {
      const label = `${make.name} times ${by} at ${view.width}`;
      const { cdp, problems } = await open(html, view);
      if (make === comparedReport && by === 57583) {
        const glance = await glanceOf(cdp);
        assert.deepEqual([glance["compare:0"].text, glance["compare:1"].text], ["5w, 3d, 22h, 40m saved", "15w, 3h, 5m saved"], label);
      }
      const found = await run(cdp, () => {
        const shown = (s) => [...document.querySelectorAll(s)].filter((n) => n.checkVisibility());
        const widths = (s) => [...new Set(shown(s).map((n) => Math.round(n.getBoundingClientRect().width)))];
        // A figure's own text against the box that holds it, on either side.
        const spills = shown(".gl-v .dur, .big > .dur, .vs-v, .gb-v, .ft-v, .rr-v").filter((n) => {
          const range = document.createRange();
          range.selectNodeContents(n.querySelector('[aria-hidden="true"]') ?? n);
          const text = range.getBoundingClientRect();
          const cell = (n.closest(".gl, .hero-num, .across-sum") && !n.matches(".vs-v") ? n.closest(".gl, .hero-num, .across") : n).getBoundingClientRect();
          return text.right > cell.right + 1 || text.left < cell.left - 1;
        }).map((n) => `${n.className}: ${n.textContent}`);
        const ticks = shown("#timeline .axis span").map((n) => [n.textContent, n.getBoundingClientRect()]);
        const meet = ticks.slice(1).flatMap(([text, box], i) => (box.left < ticks[i][1].right + 2 ? [`${ticks[i][0]} and ${text}`] : []));
        return { spills, meet, attempts: widths(".rr-bar"), pairs: widths("#glance .vs-t") };
      });
      assert.deepEqual(found.spills, [], `${label}: a time leaves its place`);
      if (by < 57583) assert.deepEqual(found.meet, [], `${label}: the timeline's labels meet`);
      for (const kind of ["attempts", "pairs"]) assert.ok(found[kind].length <= 1 && !(found[kind][0] < 40), `${label}: ${kind} are drawn on tracks of ${found[kind]}px`);
      const m = await run(cdp, measure);
      assert.ok(m.scrollWidth <= m.vw && !m.offenders.length && !m.clipped.length, `${label}: ${JSON.stringify(m)}`);
      assert.deepEqual(await run(cdp, chartFit), [], `${label}: chart text collides or leaves its chart`);
      assert.deepEqual(problems, []);
      cdp.close();
    }
  }
});

test("desktop, laptop and mobile layouts stay inside the viewport and legible, in light and dark", async () => {
  const views = [
    [singleReport, DESKTOP, false], [singleReport, LAPTOP, false], [singleReport, MOBILE, false],
    [comparisonReport, DESKTOP, false], [comparisonReport, MOBILE, false], [missingReport, MOBILE, false],
    [singleReport, DESKTOP, true], [comparisonReport, MOBILE, true],
    [savingsReport, DESKTOP, false], [savingsReport, LAPTOP, false], [savingsReport, MOBILE, true],
    [pricedReport, DESKTOP, false], [pricedReport, LAPTOP, true], [pricedReport, MOBILE, false], [pricedReport, MOBILE, true],
    [comparedReport, DESKTOP, true], [comparedReport, LAPTOP, false], [comparedReport, MOBILE, false], [comparedReport, MOBILE, true],
    [historicalReport, DESKTOP, false], [historicalReport, MOBILE, true],
    [replayReport, DESKTOP, false], [replayReport, LAPTOP, true], [replayReport, MOBILE, true], [replayReport, NARROW, false],
  ];
  for (const [make, view, dark] of views) {
    const { cdp, problems } = await open(renderReport(make()).html, view, { dark });
    const label = `${make.name} at ${view.width}${dark ? " dark" : ""}`;
    if (view.mobile) await click(cdp, ".lsum");
    await click(cdp, '#map .node[data-family="build"]');
    await click(cdp, "#explorer tr.jobrow button.open");
    const check = async (stage) => {
      const m = await run(cdp, measure);
      assert.ok(m.scrollWidth <= m.vw, `${label}, ${stage}: page scrolls sideways (${m.scrollWidth} > ${m.vw})`);
      assert.deepEqual(m.offenders, [], `${label}, ${stage}: elements past the viewport`);
      assert.deepEqual(m.clipped, [], `${label}, ${stage}: clipped text`);
      assert.deepEqual(m.contrast, [], `${label}, ${stage}: low contrast text`);
      assert.deepEqual(await run(cdp, chartFit), [], `${label}, ${stage}: chart text collides or leaves its chart`);
      assert.deepEqual(await run(cdp, thinFills), [], `${label}, ${stage}: a bar is not as tall as its track`);
    };
    await check("a job record open");
    await click(cdp, "#fampanel .go:last-child");
    await click(cdp, '[data-filter="cmd-all"]');
    await check("every command listed");
    // Every reading note opened at once still fits and stays legible.
    await run(cdp, () => { for (const d of document.querySelectorAll("details.how")) d.open = true; });
    await settle(cdp);
    await check("every reading note open");
    if (!view.mobile) {
      const overlap = await run(cdp, () => { const a = document.querySelector(".ledge").getBoundingClientRect(); const b = document.querySelector(".id").getBoundingClientRect(); return a.right - b.left; });
      assert.ok(overlap <= 0.5, `${label}: the photograph overlaps the text`);
    }
    if (view.width > 1180) {
      await press(cdp, '.bar nav a[href="#explorer"]');
      const gap = await run(cdp, () => document.getElementById("explorer-h").getBoundingClientRect().top - document.getElementById("bar").getBoundingClientRect().bottom);
      assert.ok(gap >= 0, `${label}: the sticky bar covers the section heading`);
    }
    assert.deepEqual(problems, []);
    cdp.close();
  }
});

// The setup page's own markup and policy are checked where Go serves them (reportentry/setup_test.go). Here its
// script runs over the two elements it needs, and GitHub's answer is given from inside the browser.
test("the setup page shows a repository's runs only when GitHub calls it public by name, and says what else happened", async () => {
  const script = readFileSync(new URL("../../collector/internal/reportentry/setup.js", import.meta.url), "utf8");
  const page = `<!doctype html><meta charset="utf-8"><div id="runs" data-repo="Example/widgets" tabindex="-1"><p role="status"></p></div><script>${script}</script>`;
  const API = "https://api.github.com/repos/Example/widgets/actions/runs?per_page=10";
  const ours = { full_name: "example/Widgets", private: false };
  const runOf = (id, repository, over = {}) => ({ id, name: "CI", display_title: "Fix the build", event: "pull_request", head_branch: "fix/build", run_number: id, status: "completed", conclusion: "success", run_started_at: "2020-02-03T04:05:06Z", html_url: "https://evil.invalid/", repository, ...over });
  const reply = (body, status = 200, headers = {}) => ({ status, headers: { "access-control-allow-origin": "*", "access-control-expose-headers": "Retry-After, X-RateLimit-Remaining, X-RateLimit-Reset", "content-type": "application/json", ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) });
  const visit = async (answer) => {
    const cdp = await newTarget(chrome);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    const problems = cdp.trackProblems();
    const requests = await cdp.intercept("*", (request) => (request.url === PAGE ? { status: 200, headers: { "content-type": "text/html" }, body: page } : answer(request)));
    const loaded = cdp.nextEvent("Page.loadEventFired");
    await cdp.send("Page.navigate", { url: PAGE });
    await loaded;
    const settled = () => cdp.evaluate(`new Promise((done) => { const look = () => (document.getElementById("runs").hasAttribute("aria-busy") ? requestAnimationFrame(look) : done()); look(); })`);
    const read = () => run(cdp, () => ({
      said: document.querySelector('[role="status"]').textContent, retry: document.querySelectorAll("#runs button").length, all: document.getElementById("runs").textContent,
      rows: [...document.querySelectorAll("#runs li")].map((li) => [...li.children].map((n) => (n.href ? `${n.textContent} ${n.href}` : n.textContent))),
    }));
    await settled();
    return { cdp, requests, problems, settled, read };
  };

  // Its own runs, whatever case GitHub spells the name in. Text stays text, and no address in the answer is used.
  const good = await visit(() => reply({ total_count: 4648, workflow_runs: [
    runOf(7, ours, { display_title: HOSTILE, head_branch: "\u202egnp.\u0000exe" }), runOf(8, ours, { display_title: "CI", event: "schedule", status: "queued", conclusion: null }),
    runOf(9, ours, { conclusion: "constructor" }), runOf(10, { ...ours, private: true }, { display_title: "SECRET" }), runOf(11, { ...ours, full_name: "example/other" }, { display_title: "SECRET" }),
    runOf(12, { full_name: ours.full_name }, { display_title: "SECRET" }), runOf("13", ours, { display_title: "SECRET" }), null,
  ] }));
  const link = "https://github.com/Example/widgets/actions/runs";
  assert.deepEqual((await good.read()).rows, [
    [`${HOSTILE} ${link}/7`, "Succeeded", "CI #7 \u00b7 pull request \u00b7 gnp. exe", "3 Feb 2020, 04:05 UTC"],
    [`CI #8 ${link}/8`, "Queued", "schedule \u00b7 fix/build", "3 Feb 2020, 04:05 UTC"],
    [`Fix the build ${link}/9`, "Unknown", "CI #9 \u00b7 pull request \u00b7 fix/build", "3 Feb 2020, 04:05 UTC"],
  ]);
  assert.equal((await good.read()).said, "The 3 newest of 4,648.");
  assert.equal(await run(good.cdp, () => window.__pwned ?? document.querySelectorAll("#runs img, #runs b").length), 0);
  const asked = good.requests.filter((r) => r.url !== PAGE && !r.url.endsWith("/favicon.ico"));
  assert.deepEqual(asked.map((r) => [r.method, r.url, r.headers.Referer, r.headers.Cookie]), [["GET", API, undefined, undefined]]);

  // Anything else shows no run. A refusal is called a limit only when GitHub marks it as one.
  for (const [answer, said, retry] of [
    [() => reply({ total_count: 1, workflow_runs: [runOf(10, { ...ours, private: true }, { display_title: "SECRET" })] }), /didn\u2019t name this repository as public/, 0],
    [() => reply({ total_count: 0, workflow_runs: [] }), /shows no Actions runs/, 0],
    [() => reply({}, 404), /doesn\u2019t show a public repository by this name/, 0],
    [() => reply("", 301, { location: "https://api.github.com/repositories/1/actions/runs" }), /has moved this repository/, 0],
    [() => reply({}, 403, { "x-ratelimit-remaining": "12" }), /wouldn\u2019t show this repository\u2019s runs/, 0],
    [() => reply({}, 403, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(Date.UTC(2020, 0, 1, 16, 45) / 1000) }), /limits how often.*after 16:45 UTC\.$/, 1],
    [() => reply({}, 429), /limits how often.*later\.$/, 1],
    [() => reply({}, 502), /didn\u2019t answer/, 1],
    [() => reply("{nope"), /didn\u2019t answer/, 1],
    [() => null, /didn\u2019t answer/, 1],
  ]) {
    const { read, requests, problems } = await visit(answer);
    const seen = await read();
    assert.match(seen.said, said);
    assert.deepEqual([seen.rows, seen.retry, seen.all.includes("SECRET")], [[], retry, false], String(said));
    assert.equal(requests.filter((r) => r.url === API).length, 1, "a redirect is not followed and nothing is asked twice");
    assert.deepEqual(problems, []);
  }

  // Trying again asks once more, and the answer takes the place of the failure.
  let calls = 0;
  const again = await visit((request) => (request.url === API && calls++ ? reply({ total_count: 1, workflow_runs: [runOf(7, ours)] }) : null));
  await run(again.cdp, () => document.querySelector("#runs button").click());
  await again.settled();
  const seen = await again.read();
  assert.deepEqual([calls, seen.rows.length, seen.said, seen.retry, await run(again.cdp, () => document.activeElement.id)], [2, 1, "1 run shown.", 0, "runs"]);
});
