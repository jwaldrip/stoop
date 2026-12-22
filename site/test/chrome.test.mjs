import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { launchChrome, newTarget, waitFor } from "./support/chrome.mjs";

const shellQuote = (text) => `'${text.replaceAll("'", "'\\''")}'`;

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
