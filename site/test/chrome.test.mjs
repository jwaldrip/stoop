import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureBuilt, SITE_DIR } from "./support/build.mjs";
import { launchChrome, newTarget, serveSite, waitFor } from "./support/chrome.mjs";

const shellQuote = (text) => `'${text.replaceAll("'", "'\\''")}'`;

// Where the letters of a header stand, from its rendered pixels at four to one: the top and the foot
// of the wordmark's first o, which has neither ascender nor descender, and of the capital that
// begins each word beside it. A row counts when it holds a pixel at least half as far from the
// background as the box's strongest, so the edge is the letter's own and not its antialiasing.
async function letters(cdp, words) {
  const boxes = await cdp.evaluate(`document.fonts.ready.then(() => {
    const header = document.querySelector(".bar, .rail"), svg = header.querySelector(".lockup svg").getBoundingClientRect();
    // The o runs from x 197 to 247 in a drawing 149 high that starts at x 14.
    const x = (at) => svg.left + (at - 14) * svg.height / 149;
    return [{ left: x(197), right: x(247), top: svg.top, bottom: svg.bottom }, ...${JSON.stringify(words)}.map((word) => {
      const walk = document.createTreeWalker(header, NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walk.nextNode())) {
        if (node.data.trim() !== word) continue;
        const range = document.createRange(), start = node.data.indexOf(word);
        range.setStart(node, start);
        range.setEnd(node, start + 1);
        const { left, right, top, bottom, width } = range.getBoundingClientRect();
        if (width) return { left, right, top, bottom };
      }
      throw new Error("no " + word + " in the header");
    })];
  })`);
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
  return cdp.evaluate(`(async () => {
    const image = new Image();
    image.src = "data:image/png;base64,${data}";
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = image.width; canvas.height = image.height;
    const paint = canvas.getContext("2d", { willReadFrequently: true });
    paint.drawImage(image, 0, 0);
    const scale = image.width / innerWidth;
    return ${JSON.stringify(boxes)}.map((b) => {
      const x = Math.round(b.left * scale), y = Math.round(b.top * scale), w = Math.round((b.right - b.left) * scale), h = Math.round((b.bottom - b.top) * scale);
      const { data } = paint.getImageData(x, y, w, h);
      const far = (i) => Math.abs(data[i] - data[0]) + Math.abs(data[i + 1] - data[1]) + Math.abs(data[i + 2] - data[2]);
      const rows = Array.from({ length: h }, (_, r) => { let most = 0; for (let c = 0; c < w; c++) most = Math.max(most, far((r * w + c) * 4)); return most; });
      const inked = Math.max(...rows) / 2;
      return { top: (y + rows.findIndex((v) => v >= inked)) / scale, foot: (y + rows.findLastIndex((v) => v >= inked) + 1) / scale };
    });
  })()`);
}

test("the words of every header stand on the wordmark's line, their capitals as tall as its letters", async () => {
  ensureBuilt();
  const chrome = await launchChrome();
  const site = await serveSite(SITE_DIR);
  try {
    const nav = ["How it works", "Totals", "CI", "Docs", "Roadmap", "GitHub", "Theme: System"];
    for (const [path, width, theme, words] of [
      ["index.html", 1440, "light", nav], ["index.html", 1440, "dark", nav], ["index.html", 1100, "light", nav],
      ["index.html", 390, "light", ["Menu"]], ["docs/ci.html", 390, "light", ["CI recipes"]], ["docs/ci.html", 820, "dark", ["CI recipes"]],
    ]) {
      const cdp = await newTarget(chrome);
      await cdp.send("Page.enable");
      await cdp.intercept("https://metrics.stoop.build/*", () => null);
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 160, deviceScaleFactor: 4, mobile: width < 600 });
      await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
      const loaded = cdp.nextEvent("Page.loadEventFired");
      await cdp.send("Page.navigate", { url: `${site.origin}/${path}` });
      await loaded;
      const apart = async () => {
        const [mark, ...beside] = await letters(cdp, words);
        return beside.map((l, i) => ({ word: words[i], top: Math.abs(l.top - mark.top), foot: Math.abs(l.foot - mark.foot) }));
      };
      for (const { word, top, foot } of await apart()) {
        assert.ok(foot <= 0.75, `${word} on ${path} at ${width}px, ${theme}: its foot is ${foot}px off the wordmark's`);
        assert.ok(top <= 1, `${word} on ${path} at ${width}px, ${theme}: its top is ${top}px off the wordmark's`);
      }
      // The measurement can fail: centred by its box alone, the lockup drops its letters about 5px.
      await cdp.evaluate(`document.querySelector(".bar .lockup, .rail .lockup").style.translate = "none"`);
      for (const { word, foot } of await apart()) assert.ok(foot > 4, `${word} on ${path}: ${foot}px off once the lift is gone`);
      cdp.close();
    }
    // In the wide docs layout the lockup stands alone over the chapters, so it is not moved.
    const cdp = await newTarget(chrome);
    await cdp.send("Page.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    const loaded = cdp.nextEvent("Page.loadEventFired");
    await cdp.send("Page.navigate", { url: `${site.origin}/docs/ci.html` });
    await loaded;
    assert.equal(await cdp.evaluate(`getComputedStyle(document.querySelector(".rail .lockup")).translate`), "none");
  } finally {
    await site.close();
    await chrome.close();
  }
});

test("a finished report test retires its pages, even with a disconnected client", async () => {
  const chrome = await launchChrome();
  try {
    const pages = async () => {
      const response = await fetch(`http://127.0.0.1:${chrome.port}/json/list`);
      return (await response.json()).filter((p) => p.type === "page").map((p) => p.id).sort();
    };
    const before = await pages();
    const first = await newTarget(chrome);
    const second = await newTarget(chrome);
    await Promise.all([first.send("Page.enable"), second.send("Page.enable")]);
    assert.equal((await pages()).length, before.length + 2);
    first.close();
    const interrupted = assert.rejects(second.evaluate("new Promise(() => {})"), /DevTools closed/);
    await second.send("Page.getFrameTree");
    await chrome.closePages();
    await interrupted;
    await waitFor(async () => { assert.deepEqual(await pages(), before); return true; }, 5000);
  } finally {
    await chrome.close();
  }
});

test("a browser that never starts DevTools is killed and its profile is removed", async () => {
  const root = await mkdtemp(join(tmpdir(), "stoop-chrome-test-"));
  const fake = join(root, "fake-chrome");
  const report = join(root, "process.txt");
  let pid;
  let profile;
  try {
    await writeFile(fake, `#!/bin/sh\ntrap '' TERM\nprintf '%s\\n' "$$" "$@" > ${shellQuote(report)}\nexec /bin/sleep 60\n`);
    await chmod(fake, 0o700);
    await assert.rejects(launchChrome(fake, 1500), /timed out after 1500 ms/);
    const lines = (await readFile(report, "utf8")).trim().split("\n");
    pid = Number(lines[0]);
    assert.ok(Number.isInteger(pid) && pid > 0);
    const argument = lines.find((line) => line.startsWith("--user-data-dir="));
    assert.ok(argument, "the launched child received a profile");
    profile = argument.slice("--user-data-dir=".length);
    assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
    assert.equal(existsSync(profile), false);
    pid = undefined;
  } finally {
    if (pid) {
      try { process.kill(pid, "SIGKILL"); } catch (error) { if (error.code !== "ESRCH") throw error; }
    }
    if (profile) await rm(profile, { recursive: true, force: true });
    await rm(root, { recursive: true, force: true });
  }
});

test("a stalled DevTools response times out and cleans up", async () => {
  const root = await mkdtemp(join(tmpdir(), "stoop-chrome-stall-"));
  const fake = join(root, "fake-chrome");
  const server = join(root, "server.cjs");
  const report = join(root, "request.json");
  let child;
  try {
    await writeFile(server, `
const fs = require("node:fs");
const http = require("node:http");
const args = process.argv.slice(2);
const value = (key) => args.find((arg) => arg.startsWith(key)).slice(key.length);
const port = Number(value("--remote-debugging-port="));
const profile = value("--user-data-dir=");
http.createServer(() => fs.writeFileSync(${JSON.stringify(report)}, JSON.stringify({ pid: process.pid, profile })))
  .listen(port, "127.0.0.1");
`);
    await writeFile(fake, `#!/bin/sh\nexec ${shellQuote(process.execPath)} ${shellQuote(server)} "$@"\n`);
    await chmod(fake, 0o700);
    await assert.rejects(launchChrome(fake, 2000), /timed out after 2000 ms/);
    child = JSON.parse(await readFile(report, "utf8"));
    assert.throws(() => process.kill(child.pid, 0), { code: "ESRCH" });
    child.pid = undefined;
    assert.equal(existsSync(child.profile), false);
  } finally {
    if (!child && existsSync(report)) child = JSON.parse(await readFile(report, "utf8"));
    if (child) {
      if (child.pid) {
        try { process.kill(child.pid, "SIGKILL"); } catch (error) { if (error.code !== "ESRCH") throw error; }
      }
      await rm(child.profile, { recursive: true, force: true });
    }
    await rm(root, { recursive: true, force: true });
  }
});

test("a browser that cannot spawn fails and removes its profile", async () => {
  const root = await mkdtemp(join(tmpdir(), "stoop-chrome-missing-"));
  const previous = process.env.TMPDIR;
  try {
    process.env.TMPDIR = root;
    await assert.rejects(launchChrome(join(root, "missing"), 1500), /ENOENT/);
    assert.deepEqual(await readdir(root), []);
  } finally {
    if (previous === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previous;
    await rm(root, { recursive: true, force: true });
  }
});
