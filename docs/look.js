"use strict";
// The colours of the page: Pine to begin with, or another dark shade, or light. Loaded in
// the head, before anything is drawn, so a dark page never flashes white. The shades are at
// the top of explorer.css; this file only names one on the page and keeps the choice.
window.Look = (() => {
  const KEY = "trawl-look", SHADE = "trawl-shade", DARK = "pine", root = document.documentElement;
  const LOOKS = [["pine", "Pine"], ["slate", "Slate"], ["graphite", "Graphite"], ["plum", "Plum"], ["light", "Light"], ["device", "Same as this device"]];
  const night = matchMedia("(prefers-color-scheme: dark)");
  const read = (key) => { try { const kept = localStorage.getItem(key); return LOOKS.some(([id]) => id === kept) ? kept : ""; } catch { return ""; } };
  const keep = (key, id) => { try { if (id) localStorage.setItem(key, id); else localStorage.removeItem(key); } catch { /* kept for this visit only */ } };
  // What was picked, or nothing yet, and the dark shade last worn: the one to go back to.
  let picked = read(KEY), shade = read(SHADE) || DARK;

  const now = () => picked === "device" ? (night.matches ? shade : "light") : picked || DARK;
  function wear() {
    const look = now(), dark = look !== "light";
    root.dataset.look = look;
    root.toggleAttribute("data-dark", dark);
    root.classList.toggle("dark", dark);
    dispatchEvent(new Event("trawl-look"));
  }
  function pick(id) {
    picked = id;
    keep(KEY, id);
    if (id && id !== "light" && id !== "device") keep(SHADE, shade = id);
    wear();
  }
  const flip = () => pick(now() === "light" ? shade : "light");

  // A small window in the shade's own colours. The device's row is half of each.
  function swatch(id) {
    const box = document.createElement("span");
    box.className = "look-swatch";
    for (const look of id === "device" ? ["light", DARK] : [id]) {
      const part = document.createElement("i");
      part.dataset.look = look;
      part.append(document.createElement("b"));
      box.append(part);
    }
    return box;
  }

  const drawn = (path) => '<svg viewBox="0 0 24 24" class="icon" aria-hidden="true"><path d="' + path + '"/></svg>';
  const SUN = drawn("M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"), MOON = drawn("M19.5 14.2A8 8 0 0 1 9.8 4.5a8 8 0 1 0 9.7 9.7z");

  // One click goes between light and dark. The arrow beside it drops down the shades. Every page uses this one.
  function picker() {
    const box = document.createElement("span"), turn = document.createElement("button"), more = document.createElement("details"), top = document.createElement("summary"), list = document.createElement("div");
    box.className = "look";
    turn.type = "button";
    turn.className = "look-flip";
    turn.addEventListener("click", flip);
    more.className = "menu look-more";
    top.title = "Shades";
    top.setAttribute("aria-label", "Shades");
    top.innerHTML = drawn("M7 10l5 5 5-5");
    list.className = "look-list";
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", "Shades");
    const rows = LOOKS.map(([id, name]) => {
      const row = document.createElement("button"), words = document.createElement("span");
      row.type = "button";
      words.textContent = name;
      row.append(swatch(id), words);
      row.addEventListener("click", () => pick(id));
      return row;
    });
    list.append(...rows);
    more.append(top, list);
    box.append(turn, more);
    const mark = () => {
      const light = now() === "light";
      turn.innerHTML = (light ? MOON : SUN) + "<span>" + (light ? "Dark" : "Light") + "</span>";
      turn.title = light ? "Switch to dark" : "Switch to light";
      turn.setAttribute("aria-label", turn.title);
      rows.forEach((row, i) => row.setAttribute("aria-pressed", String(LOOKS[i][0] === (picked || DARK))));
    };
    mark();
    addEventListener("trawl-look", mark);
    document.addEventListener("click", (e) => { if (!more.contains(e.target)) more.open = false; });
    more.addEventListener("keydown", (e) => { if (e.key === "Escape" && more.open) { more.open = false; top.focus(); e.stopPropagation(); } });
    return box;
  }

  wear();
  night.addEventListener("change", wear);
  // Another tab of the same site changed it.
  addEventListener("storage", (e) => { if (e.key === KEY || e.key === SHADE) { picked = read(KEY); shade = read(SHADE) || DARK; wear(); } });
  addEventListener("DOMContentLoaded", () => document.querySelector(".start > header")?.append(picker()));
  return { picker, pick, flip, now };
})();
