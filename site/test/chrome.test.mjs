import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { launchChrome } from "./support/chrome.mjs";

const shellQuote = (text) => `'${text.replaceAll("'", "'\\''")}'`;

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
