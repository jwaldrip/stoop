// The `stoop report ci` page in an isolated headless Chrome. The template is rendered the way the
// CLI renders it, from small invented fixtures, and the browser is handed the page from inside
// itself: every other request is refused and recorded, so a load from the network fails the test.
// Each control is exercised and its rows are compared, as exact sets, with sets computed here
// from the fixture rather than read back from the page.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { findChrome, launchChrome, newTarget } from "./support/chrome.mjs";
import { HOSTILE, REPO, TEMPLATE, comparisonReport, key, missingReport, renderReport, singleReport } from "./support/report.mjs";

const PAGE = "http://report.invalid/report.html";
const DESKTOP = { width: 1440, height: 900, mobile: false };
const LAPTOP = { width: 1100, height: 800, mobile: false };
const MOBILE = { width: 390, height: 844, mobile: true };
// The size a link preview is taken at: 600 by 315 CSS pixels.
const PREVIEW = { width: 600, height: 315, mobile: false, scale: 2 };

let chrome;
before(async () => { chrome = await launchChrome(findChrome()); });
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
const pairs = (list) => list.map(([job, n]) => `${job} ${key(n)}`).sort();
const commandsOf = (report, index, pred) => report.runs[index].jobs.flatMap((j) => j.commands.filter((c) => pred(c, j)).map((c) => `${j.id} ${c.key}`)).sort();

test("the template carries each token once and writes no markup from data", () => {
  const source = readFileSync(TEMPLATE, "utf8");
  assert.deepEqual(source.match(/__STOOP_[A-Z]*__/g).sort(), ["__STOOP_DATA__", "__STOOP_LOGO__", "__STOOP_MONO__", "__STOOP_PHOTO__", "__STOOP_SANS__"]);
  assert.equal(source.split("__STOOP_").length - 1, 5, "no other __STOOP_ text, which the CLI would read as a token");
  assert.match(source, /<div id="stoop-data" hidden>__STOOP_DATA__<\/div>/);
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
  assert.doesNotMatch(source, /[\u2013\u2014]/, "no en or em dash");
  const addresses = new Set(source.match(/https?:\/\/[^\s"'`)<\\]+/g));
  for (const address of addresses) assert.ok(address.startsWith("https://github.com/") || address === "http://www.w3.org/2000/svg", address);
  const { used } = renderReport(singleReport());
  assert.deepEqual(used.sort(), ["DATA", "LOGO", "MONO", "PHOTO", "SANS"]);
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

test("a single run loads nothing, keeps hostile text as text and links only to this repository's Actions", async () => {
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
  for (const href of hrefs) assert.ok(href.startsWith("#") || allowed.test(href), `unexpected link ${href}`);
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

  const answers = await run(cdp, () => [...document.querySelectorAll("#answers .ans")].map((a) => ({
    q: a.querySelector("h3").textContent,
    figures: [...a.querySelectorAll(".fig b")].map((b) => b.textContent),
    states: [...a.querySelectorAll(".ev")].map((e) => e.dataset.state),
  })));
  assert.deepEqual(answers.map((a) => a.q), ["Did proof reuse work?", "What actually ran?", "Did the planner avoid runner starts?", "Why did work rerun?"]);
  assert.deepEqual(answers.map((a) => a.figures[0]), ["7", "14", "3", "10"]);
  assert.deepEqual(answers.map((a) => a.states[0]), ["partial", "partial", "partial", "observed"], "coverage gaps and a planner conflict keep the evidence partial");
  const text = await run(cdp, () => document.body.innerText);
  assert.doesNotMatch(text, /all clear|all good|no issues/i);
  assert.doesNotMatch(text, /speed ?up|faster|saved you/i);
  assert.match(text, /Elapsed, run start to finish/);
  assert.match(text, /Runner time, the sum of 14 job durations/);
  assert.match(text, /Not a measured saving for this run/);
  assert.match(text, /1 more receipt says omitted, but a job with that name started/);
  cdp.close();
});

test("a link preview's first screen shows the brand and nothing from the run, and the report scrolls on below it", async () => {
  for (const make of [singleReport, comparisonReport, missingReport]) {
    const report = make();
    const { cdp, problems } = await open(renderReport(report).html, PREVIEW);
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
      return {
        cover: [Math.round(cover.top), Math.round(cover.bottom)],
        vh,
        seen,
        leaked: seen.filter((s) => secrets.some((x) => s.text.includes(x))).map((s) => s.text),
        tall: document.documentElement.scrollHeight,
      };
    }, [report.repo, ...report.runs.map((r) => String(r.id)), ...report.runs.flatMap((r) => r.jobs.map((j) => j.name))]);
    assert.deepEqual(shot.cover, [0, PREVIEW.height], `${make.name}: the cover fills the first screen`);
    assert.deepEqual(shot.seen.filter((s) => !s.inCover), [], `${make.name}: only the cover's text is on the first screen`);
    assert.deepEqual(shot.seen.map((s) => s.text), ["CI report", "What ran, what stoop skipped, and why.", "Scroll for the report"]);
    assert.deepEqual(shot.leaked, []);
    await run(cdp, () => window.scrollTo(0, innerHeight));
    await settle(cdp);
    const below = await run(cdp, () => {
      const bar = document.getElementById("bar").getBoundingClientRect();
      const repo = document.querySelector("h1.repo").getBoundingClientRect();
      return { bar: Math.round(bar.top), repoTop: Math.round(repo.top), repoText: document.querySelector("h1.repo").textContent };
    });
    assert.equal(below.bar, 0, `${make.name}: past the cover, the bar sticks to the top`);
    assert.ok(below.repoTop > 0 && below.repoTop < PREVIEW.height, `${make.name}: the report starts right below the cover`);
    assert.equal(below.repoText, report.repo);
    assert.ok(shot.tall > PREVIEW.height * 4, `${make.name}: the whole report follows`);
    assert.deepEqual(problems, []);
    cdp.close();
  }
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
  const between = await run(cdp, () => [...document.querySelectorAll("#answers .ans")].pop().querySelector(".fig b").textContent);
  assert.equal(between, "5");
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
    states: [...document.querySelectorAll("#answers .ev")].map((e) => e.dataset.state),
    planner: document.querySelector("#planner .planstate .word").textContent,
    timeline: document.querySelector("#timeline .empty")?.textContent ?? null,
    times: [...document.querySelectorAll("#rows tr.jobrow .c-time")].map((td) => td.textContent),
    jobs: [...document.querySelectorAll("#rows tr.jobrow")].map((r) => r.dataset.job).sort(),
    elapsed: [...document.querySelectorAll("#timeline .stat b")].map((b) => b.textContent),
  }));
  for (const expected of [/timestamp that is not ISO UTC/, /no known coverage value/, /without a valid ID and name was left out/, /appears more than once/, /command time without a source/]) {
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

test("desktop, laptop and mobile layouts stay inside the viewport and legible, in light and dark", async () => {
  const views = [
    [singleReport, DESKTOP, false], [singleReport, LAPTOP, false], [singleReport, MOBILE, false],
    [comparisonReport, DESKTOP, false], [comparisonReport, MOBILE, false], [missingReport, MOBILE, false],
    [singleReport, DESKTOP, true], [comparisonReport, MOBILE, true],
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
    };
    await check("a job record open");
    await click(cdp, "#fampanel .go:last-child");
    await click(cdp, '[data-filter="cmd-all"]');
    await check("every command listed");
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
