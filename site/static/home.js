// The home page's own controls: tabs (install, how it works, CI recipes), the field-guide
// search in the top bar, and the menu on narrow screens. Without scripts every tab panel stays
// open, one after another, and the search box stays hidden; the bar still links the docs.
(() => {
  function tabs(box) {
    const list = box.querySelector('[role="tablist"]');
    const tabs = [...list.querySelectorAll('[role="tab"]')];
    const panel = (tab) => document.getElementById(tab.getAttribute("aria-controls"));
    const pick = (tab, focus) => {
      for (const t of tabs) {
        const on = t === tab;
        t.setAttribute("aria-selected", String(on));
        t.tabIndex = on ? 0 : -1;
        panel(t).hidden = !on;
      }
      if (focus) tab.focus();
    };
    tabs.forEach((tab, i) => {
      tab.addEventListener("click", () => pick(tab));
      tab.addEventListener("keydown", (e) => {
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (step) {
          e.preventDefault();
          pick(tabs[(i + step + tabs.length) % tabs.length], true);
        } else if (e.key === "Home" || e.key === "End") {
          e.preventDefault();
          pick(tabs[e.key === "Home" ? 0 : tabs.length - 1], true);
        }
      });
    });
    pick(tabs.find((t) => t.getAttribute("aria-selected") === "true") ?? tabs[0]);
  }

  function search(box) {
    const input = box.querySelector("input");
    const results = box.querySelector(".results");
    const items = [...results.querySelectorAll("li")];
    let none = null;
    const open = (on) => {
      box.classList.toggle("open", on);
      input.setAttribute("aria-expanded", String(on));
    };
    const filter = () => {
      const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      let shown = 0;
      for (const li of items) {
        const hit = words.every((w) => li.textContent.toLowerCase().includes(w));
        li.hidden = !hit;
        if (hit) shown++;
      }
      if (!none) {
        none = document.createElement("li");
        none.className = "none";
        none.textContent = "No page matches.";
        results.append(none);
      }
      none.hidden = shown > 0;
    };
    input.addEventListener("focus", () => { filter(); open(true); });
    input.addEventListener("input", () => { filter(); open(true); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { open(false); input.blur(); }
      if (e.key === "Enter") {
        const first = items.find((li) => !li.hidden);
        if (first) first.querySelector("a").click();
      }
    });
    document.addEventListener("click", (e) => { if (!box.contains(e.target)) open(false); });
    document.addEventListener("keydown", (e) => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName ?? "");
      if (e.key === "/" && !typing && box.offsetParent !== null) {
        e.preventDefault();
        input.focus();
      }
    });
    box.classList.add("ready");
  }

  function menu(bar) {
    const button = bar.querySelector(".menu");
    if (!button) return;
    const set = (on) => {
      bar.classList.toggle("open", on);
      button.setAttribute("aria-expanded", String(on));
      button.textContent = on ? "Close" : "Menu";
    };
    button.addEventListener("click", () => set(!bar.classList.contains("open")));
    for (const a of bar.querySelectorAll("nav a")) a.addEventListener("click", () => set(false));
  }

  function init() {
    document.querySelectorAll("[data-tabs]").forEach(tabs);
    const box = document.querySelector(".bar .search");
    if (box) search(box);
    const bar = document.querySelector(".bar");
    if (bar) menu(bar);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
