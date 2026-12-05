// Builds the self-contained redesign mock: reads src.html and inlines every font,
// image, logo, badge and fixture it names, so index.html opens with no network at all.
// Usage: node mock/site-redesign/build.mjs
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..");
const read = (...p) => readFileSync(join(repo, ...p));
const b64 = (buf) => buf.toString("base64");

const svg = (file) =>
  read("assets", file).toString("utf8")
    .replace(/<\?xml[^>]*>/, "")
    .replace(/<title>[^<]*<\/title>/, "")
    .replace(/ width="\d+" height="\d+"/, "")
    .replace(/role="img" aria-label="stoop"/, 'aria-hidden="true" focusable="false"')
    .replaceAll('<path fill="#15181c"', '<path class="ink"')
    .trim();

let html = readFileSync(join(here, "src.html"), "utf8");
const used = new Set();
html = html
  .replace(/\{\{font:([\w.-]+)\}\}/g, (_, f) => `data:font/woff2;base64,${b64(read("site", "static", "fonts", f))}`)
  .replace(/\{\{img:([\w.-]+)\}\}/g, (_, f) => { used.add(f); return `data:image/webp;base64,${b64(read("site", "static", "images", f))}`; })
  .replace(/\{\{badge:([\w.-]+)\}\}/g, (_, f) => `data:image/svg+xml;base64,${b64(readFileSync(join(here, "badges", f)))}`)
  .replace(/\{\{json:([\w.-]+)\}\}/g, (_, f) => JSON.stringify(JSON.parse(readFileSync(join(here, "data", f), "utf8"))))
  .replaceAll("{{logo}}", svg("stoop-logo-on-light.svg"))
  .replaceAll("{{mark}}", svg("stoop-mark-on-light.svg"));

const left = html.match(/\{\{[^}]*\}\}/);
if (left) throw new Error(`unresolved placeholder ${left[0]}`);
if (/[\u2013\u2014]/.test(html)) throw new Error("en or em dash in the mock");
if (/(src|href)="(https?:)?\/\/[^"]*\.(css|js|woff2?|png|jpe?g|webp|svg)"/.test(html)) throw new Error("external asset reference");
writeFileSync(join(here, "index.html"), html);
console.log(`index.html ${(html.length / 1024).toFixed(0)} KiB, ${used.size} images`);
