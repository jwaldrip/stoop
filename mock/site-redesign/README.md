# stoop.build redesign mock

A clickable mock of a redesigned home page, not the live site. It reshapes the current page into the structure developers expect from a tool's home page (sticky bar with docs search, install tabs in the hero, a measured benchmark strip, how-it-works tabs with real terminal output, CI recipes, a docs index) and keeps the site's own story, words, palette, type and peregrine photographs.

Open `index.html` in a browser. It is one self-contained file: fonts, images, logo, badges and data are inlined, and it makes no network requests.

```sh
node mock/site-redesign/build.mjs   # rebuild index.html from src.html
```

## What is real and what is mock

- **Mock:** every collector number. The totals section renders the test fixtures from PR #191 (`data/totals-*.json`, copied verbatim) in the shape `/v1/totals` answers. The page says so in three places: the hero line, the notice beside the totals and the footer. Public reads are off until #194 closes, and the routes answer 410.
- **Real art, mock values:** the three badges in `badges/` were rendered by `collector/badge.SVG` itself, fed mock values (the fixture's `net_saved_ms`, no reports, and 42 minutes for the local variant).
- **Real:** every terminal transcript (copied from the current site and `docs/getting-started.html`), the 3.64 s and 0.29 s timings, the CI recipes (from `docs/ci.html`) and all body copy, which comes from the current site and docs.

The totals switcher previews each answer the page must handle: totals, incomplete since-launch totals, empty, paused (410) and unreachable. The state wording follows `live.js` in PR #191.

## Proof

`shots/` holds isolated headless Chrome captures at 1440 and 390 wide, the dark theme, the mobile menu and two totals states, and `measurement.json` from the `cld:image-rich-experiences` page gate, which passed: zero template tells, nearest registered site 0.564 against a threshold of 0.59.
