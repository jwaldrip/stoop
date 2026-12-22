"use strict";
// What GitHub shows anyone about this repository's workflow runs. The visitor's browser asks for it, without
// credentials, and Stoop never sees the answer. A run is drawn only when GitHub calls its repository public and
// names it as this one. Everything from GitHub goes in as text, and each link is made here from the repository and
// the run's number, never from an address in the answer.
(() => {
  const region = document.getElementById("runs");
  const status = region.querySelector("p");
  const { repo } = region.dataset;
  const OUTCOMES = {
    success: "Succeeded", failure: "Failed", cancelled: "Cancelled", timed_out: "Timed out", skipped: "Run skipped",
    neutral: "Neutral", action_required: "Action required", startup_failure: "Startup failure", stale: "Stale",
  };
  const STATES = { queued: "Queued", in_progress: "Running", waiting: "Waiting", requested: "Waiting", pending: "Waiting" };
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const count = new Intl.NumberFormat("en-US");
  const two = (n) => String(n).padStart(2, "0");
  const known = (names, key) => (typeof key === "string" && Object.hasOwn(names, key) ? key : null);

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs ?? {})) node.setAttribute(name, value);
    node.append(...children.filter(Boolean));
    return node;
  }
  // One line of plain text: no control characters, none that reorder or hide what follows, and no more than fits.
  function text(value, most) {
    if (typeof value !== "string") return "";
    const points = [...value.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "").trim()];
    return points.length > most ? `${points.slice(0, most - 1).join("")}\u2026` : points.join("");
  }
  function moment(value) {
    const t = new Date(typeof value === "string" ? value : NaN);
    return Number.isNaN(t.getTime()) ? null : t;
  }
  const clock = (t) => `${two(t.getUTCHours())}:${two(t.getUTCMinutes())} UTC`;
  // The year is said only when it is not this one.
  const day = (t) => `${t.getUTCDate()} ${MONTHS[t.getUTCMonth()]}${t.getUTCFullYear() === new Date().getUTCFullYear() ? "" : ` ${t.getUTCFullYear()}`}`;

  // GitHub compares names without regard to case, and so does this.
  const ours = (run) => run !== null && typeof run === "object" && Number.isSafeInteger(run.id) && run.id > 0
    && run.repository?.private === false && typeof run.repository.full_name === "string"
    && run.repository.full_name.toLowerCase() === repo.toLowerCase();

  function row(run) {
    const workflow = text(run.name, 60);
    const name = `${workflow}${Number.isSafeInteger(run.run_number) && run.run_number > 0 ? ` #${run.run_number}` : ""}`.trim() || `Run ${run.id}`;
    // A run started by hand or on a schedule is titled after its workflow, like every other one. Its number tells it apart.
    const title = text(run.display_title, 140);
    const titled = title !== "" && title !== workflow;
    const done = run.status === "completed" ? known(OUTCOMES, run.conclusion) : null;
    const state = done ?? known(STATES, run.status);
    const started = moment(run.run_started_at ?? run.created_at);
    return el("li", null,
      el("a", { href: `https://github.com/${repo}/actions/runs/${run.id}` }, titled ? title : name),
      el("span", { class: `mark ${state ?? "unknown"}` }, OUTCOMES[done] ?? STATES[state] ?? "Unknown"),
      el("span", { class: "of" }, [titled ? name : "", text(run.event, 40).replaceAll("_", " "), text(run.head_branch, 80)].filter(Boolean).join(" \u00b7 ")),
      started && el("time", { datetime: started.toISOString() }, `${day(started)}, ${clock(started)}`));
  }

  // GitHub allows an address a number of anonymous requests an hour, and marks the answer to one past it. Without
  // that mark a refusal is only a refusal.
  function refused({ status: code, headers }) {
    const spent = headers.get("X-RateLimit-Remaining") === "0";
    if (code !== 429 && !spent && !headers.has("Retry-After")) return { words: "GitHub wouldn\u2019t show this repository\u2019s runs to your browser." };
    const reset = new Date(Number(headers.get("X-RateLimit-Reset")) * 1000);
    return { words: `GitHub limits how often a browser can ask without signing in. Try again ${spent && reset > 0 ? `after ${clock(reset)}` : "later"}.`, retry: true };
  }

  async function ask() {
    const silent = { words: "GitHub didn\u2019t answer, so its runs aren\u2019t shown.", retry: true };
    let body;
    try {
      const response = await fetch(`https://api.github.com/repos/${repo}/actions/runs?per_page=10`, {
        headers: { Accept: "application/vnd.github+json" },
        credentials: "omit", redirect: "manual", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(15000),
      });
      if (response.type === "opaqueredirect") return { words: "GitHub has moved this repository to another name. Open it on GitHub to find the new one." };
      if (response.status === 404) return { words: "GitHub doesn\u2019t show a public repository by this name. It may be private, renamed or misspelled." };
      if ([401, 403, 429, 451].includes(response.status)) return refused(response);
      if (!response.ok) return silent;
      body = await response.json();
    } catch {
      return silent;
    }
    const list = body?.workflow_runs;
    if (!Array.isArray(list)) return silent;
    if (!list.length) return { words: "GitHub shows no Actions runs for this repository yet." };
    const runs = list.filter(ours).slice(0, 10);
    if (!runs.length) return { words: "GitHub\u2019s answer didn\u2019t name this repository as public, so its runs aren\u2019t shown." };
    const all = body.total_count;
    return { runs, words: Number.isSafeInteger(all) && all > runs.length ? `The ${runs.length} newest of ${count.format(all)}.` : `${runs.length} ${runs.length === 1 ? "run" : "runs"} shown.` };
  }

  // The line that says what happened stays in place, so it alone is announced, never the whole list.
  async function read() {
    region.setAttribute("aria-busy", "true");
    status.textContent = "Asking GitHub for this repository\u2019s public runs.";
    const { runs, words, retry } = await ask();
    if (runs) status.before(el("ol", { role: "list" }, ...runs.map(row)));
    status.textContent = words;
    if (retry) {
      const button = el("button", { type: "button" }, "Try again");
      button.addEventListener("click", () => {
        button.remove();
        region.focus();
        read();
      });
      status.after(button);
    }
    region.removeAttribute("aria-busy");
  }
  read();
})();
