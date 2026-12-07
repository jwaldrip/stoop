import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("the roadmap has a section for the Cargo package version", () => {
  const cargo = readFileSync(new URL("../../Cargo.toml", import.meta.url), "utf8");
  const packageSection = cargo.split(/^\[/m).find((section) => section.startsWith("package]"));
  const version = /^version\s*=\s*"([^"]+)"/m.exec(packageSection ?? "")?.[1];
  assert.ok(version, "Cargo.toml has a package version");

  const roadmap = readFileSync(new URL("../pages/docs/roadmap.html", import.meta.url), "utf8");
  const headings = [...roadmap.matchAll(/<h2(?:\s+[^>]*)?>([^<]+)<\/h2>/g)].map(([, text]) => text.trim());
  assert.ok(headings.includes(`Released in ${version}`), `site/pages/docs/roadmap.html needs a "Released in ${version}" section for Cargo.toml`);
});
