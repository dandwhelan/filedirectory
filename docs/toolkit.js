"use strict";
// The Toolkit page: every kind of record in a collection, opened like a tool of its own. The first page is a board:
// one row for each kind of record, all on the same days, so what happened together is seen together. A row opens
// its records, to search, filter, sort and read, and any one file can be opened whole.
//
// explorer.js calls page(ctx) each time there is something to show. ``ctx.state`` says what: which tool or file,
// where in it, the search, the filters and the order. Every change goes out through ``ctx.go(state, replace)``,
// which keeps the browser's history and calls page(ctx) again. Hand back the node from last time as ``ctx.node``
// and it is updated where it stands, so the search box keeps the keyboard while someone types.
// What a record says is untrusted: it only reaches the page through textContent.
window.Toolkit = (() => {
  const V = window.Visuals, { el, svg, icon, num, size } = V;
  const PAGE = 200, MOST_SAVED = 50000, SAVE_BY = 2000; // rows shown at a time, saved at most, and read at a time to save
  const MANY = 12, OPTIONS = 300, STEPS = 200; // when a list gets its own find box, and how much of one is drawn
  const LINES = 3000, MOST_HITS = 10000; // of a text file
  const CARDS = 560; // narrower than this, a row whose columns do not all fit is a block of lines
  const PARTS = 8; // the most choices a filter can have and still be shown as one bar
  const LISTED = 12; // of a long list in a row's panel, before "Show all"
  const DAY = 86400;
  const BLANK = { tool: "", path: "", at: "", q: "", filters: {}, sort: "", desc: true, from: 0, to: 0 };
  // The "?" card for an opened file's kind, where it has another name.
  const LEARN_OF = { history: "powershell", tools: "remote-tools" };
  // Each question keeps the colour it has on the Investigate page.
  const HUES = { "What ran": 0, "In and out": 1, "Who was here": 2, "Set to start": 3, "What changed": 4, "What people did": 5, "The machine": 6 };
  // What each tool is for, short enough for one line of the board. The tool's own page has the full sentence.
  const BRIEF = {
    prefetch: "Programs that ran, how often, and their last runs", amcache: "Programs seen here, with maker and hash", remembered: "Which account started what, and when",
    commands: "Scripts and commands, the encoded ones decoded", journal: "Files made, renamed, changed or deleted", bin: "What was deleted, when, and from where",
    signins: "Who signed in, from where, and who failed to", logs: "What Windows wrote down as it happened", remote: "Sessions in AnyDesk, TeamViewer and the like",
    browser: "Pages visited, files downloaded, words searched for", network: "How much each program sent and received", drives: "Drives plugged in and shared folders used",
    opened: "From shortcuts and recent lists, on any drive", web: "Requests to a web server that are worth reading", starts: "Services, sign-in programs and scheduled tasks",
    lists: "The Run box, typed paths and recent files",
  };
  const ruler = document.createElement("canvas").getContext("2d");

  // ------------------------------------------------------------ words

  const text = (v) => (v === null || v === undefined ? "" : Array.isArray(v) ? v.map(text).join("\n") : typeof v === "object" ? JSON.stringify(v) : String(v));
  // "1 entry", "2 entries": a unit may be given as one or as several.
  const single = (unit) => unit.replace(/ies$/, "y").replace(/(ss|x|ch|sh)es$/, "$1").replace(/([^s])s$/, "$1");
  const several = (unit) => { const one = single(unit); return /[^aeiou]y$/.test(one) ? one.slice(0, -1) + "ies" : /(?:s|x|ch|sh)$/.test(one) ? one + "es" : one + "s"; };
  const unitOf = (n, unit) => (n === 1 ? single(unit || "row") : several(unit || "row"));
  const counted = (n, unit) => num(n) + " " + unitOf(n, unit);
  // A time is Unix seconds. Nothing is kept for 0, and a damaged record can hold a number no calendar has.
  const isTime = (t) => t !== "" && t !== null && Number(t) !== 0 && Math.abs(Number(t)) < 8e12;
  const dayOf = (t) => V.sayTime(Number(t) * 1000, false), clockOf = (t) => new Date(Number(t) * 1000).toISOString().slice(-13, -5);
  const stamp = (t) => new Date(Number(t) * 1000).toISOString().replace("T", " ").slice(0, -5);
  const WEEK = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], MONTH = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const parts = (t) => { const d = new Date(Number(t) * 1000); return [WEEK[d.getUTCDay()], d.getUTCDate(), MONTH[d.getUTCMonth()], d.getUTCFullYear()]; };
  const longDay = (t) => parts(t).join(" "), shortDay = (t) => { const [, d, m] = parts(t); return `${d} ${m.slice(0, 3)}`; };
  const hour = (t) => (t % DAY ? clockOf(t).slice(0, 5) : "00:00");
  // A stretch of time in words. Both ends are inside it.
  function sayRange(from, to) {
    if (!from) return "Up to " + longDay(to);
    if (!to) return "From " + longDay(from);
    const same = Math.floor(from / DAY) === Math.floor(to / DAY), exact = to - from < 3 * DAY && (from % DAY || (to + 1) % DAY), end = (to + 1) % DAY ? hour(to + 1) : "24:00";
    if (exact) return same ? `${longDay(from)}, ${hour(from)} to ${end}` : `${dayOf(from)} ${hour(from)} to ${dayOf(to)} ${end}`;
    return same ? longDay(from) : `${dayOf(from)} to ${dayOf(to)}`;
  }
  const isNumber = (v) => typeof v === "number" || (typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v));
  const nothing = (v, type) => (type === "time" ? !isTime(v) : v === null || v === undefined || v === "");
  // One value in full, as it is shown in a row's panel and as it is copied.
  const inFull = (v, type) => (type === "time" ? `${longDay(v)}, ${clockOf(v)} UTC` : type === "size" && isNumber(v) ? (v < 1000 ? counted(Number(v), "byte") : `${size(Number(v))} (${num(v)} bytes)`) : type === "number" && isNumber(v) ? num(v) : text(v));

  // Text with every place the search found marked.
  function marked(words, q) {
    const low = words.toLowerCase(), want = (q || "").toLowerCase(), out = [];
    if (!want || low.length !== words.length) return [words];
    let from = 0;
    for (let i = low.indexOf(want); i >= 0; i = low.indexOf(want, from)) {
      if (i > from) out.push(words.slice(from, i));
      from = i + want.length;
      out.push(el("mark", {}, words.slice(i, from)));
    }
    if (from < words.length) out.push(words.slice(from));
    return out;
  }

  // A path is read name first, then the folder it was in. A web address is left whole: the site comes first in it.
  function split(path) {
    const cut = /^[a-z][a-z0-9+.-]*:\/\//i.test(path) ? 0 : Math.max(path.lastIndexOf("\\", path.length - 2), path.lastIndexOf("/", path.length - 2)) + 1;
    return [path.slice(cut), path.slice(0, Math.max(0, cut - 1))];
  }
  // Prefetch keeps paths in capitals. They are left as recorded, a little smaller, so they do not shout.
  const shouts = (s) => s.length > 8 && s === s.toUpperCase() && s !== s.toLowerCase();
  const softFolder = (folder, q) => (folder ? el("span", { className: "tk-dir" + (shouts(folder) ? " tk-caps" : "") }, ...marked(folder, q)) : "");
  const nameFirst = (path, q) => { const [name, folder] = split(path); return [el("span", { className: "tk-base" }, ...marked(name, q)), folder ? " " : "", softFolder(folder, q)]; };
  // A folder with whole steps taken out of its middle until it fits, as the folder lists do it.
  const widths = new Map();
  function wide(words, font) {
    const key = font + words;
    if (!widths.has(key)) { if (widths.size > 40000) widths.clear(); ruler.font = font; widths.set(key, ruler.measureText(words).width); }
    return widths.get(key);
  }
  function shorten(folder, room, font) {
    if (wide(folder, font) <= room) return folder;
    const mark = folder.includes("\\") ? "\\" : "/", steps = folder.split(mark);
    for (let from = 2; from < steps.length; from++) {
      const less = [steps[0], "\u2026", ...steps.slice(from)].join(mark);
      if (wide(less, font) <= room) return less;
    }
    return steps.length > 1 ? "\u2026" + mark + steps[steps.length - 1] : folder;
  }

  // A long command breaks after a slash, not in the middle of a word.
  const breaks = (pieces) => pieces.flatMap((p) => (typeof p === "string" ? p.split(/(?<=[^\s"][\\/])/).flatMap((x, i) => (i ? [el("wbr"), x] : [x])) : [p]));

  function cellOf(v, type, q, clock) {
    if (nothing(v, type)) return el("span", { className: "tk-nil", ariaHidden: "true" }, "\u2013");
    if (type === "time") return clock ? el("span", { className: "tk-clock" }, clockOf(v)) : el("span", { className: "tk-when" }, el("span", {}, dayOf(v)), " ", el("span", {}, clockOf(v)));
    if (type === "size") return isNumber(v) ? size(Number(v)) : text(v);
    if (type === "number") return isNumber(v) ? (Number(v) ? num(v) : el("span", { className: "tk-nil" }, "0")) : text(v);
    const words = text(v), web = type === "code" ? null : /^(.+?) \u00b7 (https?:\/\/.+)$/.exec(words); // a page's title, then its address
    return el("span", { className: type === "code" ? "tk-code" : "tk-words" }, ...(web ? [...marked(web[1], q), "  ", el("span", { className: "tk-dir" }, ...marked(web[2], q))] : breaks(marked(words, q))));
  }

  // The same guard as the other downloads: a spreadsheet must not run a cell as a formula.
  const csvLine = (values) => values.map((v) => {
    let s = text(v);
    if (typeof v !== "number" && s && "=+-@\t\r\n".includes(s[0])) s = "'" + s;
    return /[",\r\n]/.test(s) ? '"' + s.replaceAll('"', '""') + '"' : s;
  }).join(",") + "\r\n";
  function saveAs(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }


  // ------------------------------------------------------------ what is showing

  const whole = (s) => ({ ...BLANK, ...(s || {}), filters: (s && s.filters) || {} });
  const keyOf = (s) => JSON.stringify([s.tool, s.path, s.at, s.q, Object.entries(s.filters).filter(([, v]) => v && v.length).sort(([a], [b]) => (a < b ? -1 : 1)), s.sort, s.sort ? !!s.desc : true, s.from || 0, s.to || 0]);

  // One drop-down panel is open at a time, and a click anywhere else closes it.
  let openDrop = null;
  document.addEventListener("click", (e) => { if (openDrop && !e.composedPath().includes(openDrop.box)) openDrop.shut(); });

  function make() {
    let ctx = null, state = BLANK, asked = "", returning = false, turn = 0;
    let tools = null, axis = null, ready = true, view = null, painted = "", place = null, list = null, reader = null, came = "";
    const kept = new Map(), last = new Map(), drops = new Map(), labels = new Map(); // where someone was, by what was showing

    const root = el("div", { className: "tk" });
    const side = el("nav", { className: "tk-side", ariaLabel: "Tools" });
    const picker = el("select", { onchange: () => jump({ tool: picker.value }) });
    const crumbs = el("nav", { className: "inv-crumbs tk-crumbs", ariaLabel: "Where you are" });
    const title = el("h2", { tabIndex: -1 }), count = el("span", { role: "status" }), saveWords = el("span", {}, "Save this list");
    const save = el("button", { type: "button", onclick: () => saveList() }, icon("download"), saveWords);
    const about = el("div", { className: "tk-about" });
    const search = el("input", { type: "search", spellcheck: false, autocomplete: "off" });
    const picks = el("div", { className: "tk-picks" }), order = el("label", { className: "inline tk-order" });
    const hits = el("div", { className: "tk-hits" }), all = el("button", { type: "button", className: "link tk-all", hidden: true, onclick: () => { search.focus({ preventScroll: true }); wipe(); } }, "Clear all");
    const bar = el("form", { className: "tk-bar", role: "search" }, el("div", { className: "tk-search" }, icon("search"), search), picks, all, order, hits);
    const chips = el("div", { className: "tk-chips" });
    const times = el("div", { className: "tk-times" }), shares = el("div", { className: "tk-shares", role: "group" });
    const scope = el("div", { className: "tk-scope" }, times, shares);
    const stage = el("div", { className: "tk-stage" });
    const viewer = el("section", { className: "tk-view", ariaLabel: "Records" }, el("label", { className: "tk-choose" }, el("span", {}, "Choose a tool"), picker),
      crumbs, el("div", { className: "results-top" }, title, count, save), about, bar, chips, scope, stage);

    const toolOf = (id) => (tools || []).find((t) => t.id === id);
    const scroller = () => { let n = root.parentElement; while (n && !/auto|scroll/.test(getComputedStyle(n).overflowY)) n = n.parentElement; return n || document.scrollingElement; };
    const say = (words) => { if (ctx.say) ctx.say(words); };
    const explain = (id) => (id && ctx.explain && ctx.explain(id)) || "";
    // The colour of a tool is the colour of its question.
    function hueOf(tool) {
      if (!tool) return "q6";
      if (HUES[tool.group] !== undefined) return "q" + HUES[tool.group];
      return "q" + [...new Set(tools.map((t) => t.group))].indexOf(tool.group) % 7;
    }

    // The side list is as tall as the room there is for it.
    let room = null;
    const measure = new ResizeObserver(() => { if (room) root.style.setProperty("--tk-high", room.clientHeight + "px"); });
    V.resized(times, () => { if (view) paintTimes(); });

    // ---------------------------------------------------------- moving about

    // Where someone had got to in a list, for when they come Back to it.
    function keep() {
      if (painted && root.isConnected) kept.set(painted, { top: scroller().scrollTop, rows: list ? list.count() : 0, open: list ? list.opened() : -1 });
    }
    function move(change, replace) {
      keep();
      clearTimeout(typing);
      state = whole({ ...state, ...change });
      asked = keyOf(state);
      ctx.go({ ...state }, !!replace);
    }
    function jump(change) {
      search.value = change.q || "";
      if (openDrop) openDrop.shut();
      move({ ...BLANK, ...change });
    }
    // To the list a file was opened from, as it was left.
    const toTool = (id) => { returning = true; jump(last.get(id) || { tool: id }); };
    // What a row leads to: the file it names, or somewhere else in the open one.
    function follow(row) {
      if (row.open) jump({ tool: state.tool, path: row.open, at: row.at || "" });
      else if (state.path && nextAt(row)) jump({ tool: state.tool, path: state.path, at: row.at });
    }
    const nextAt = (row) => row.at !== undefined && row.at !== null && row.at !== "" && row.at !== state.at;

    let typing = 0;
    const lookNow = () => { clearTimeout(typing); if (search.value.trim() !== state.q) move({ q: search.value.trim() }, true); };
    search.oninput = () => { clearTimeout(typing); typing = setTimeout(lookNow, 220); };
    search.onkeydown = (e) => { if (e.key === "Enter" && e.shiftKey && reader) { e.preventDefault(); reader.step(-1); } };
    bar.onsubmit = (e) => { e.preventDefault(); if (reader && search.value.trim() === state.q) reader.step(1); else lookNow(); };

    const ask = (offset, limit, s = state) => {
      const o = { q: s.q, filters: s.filters, sort: s.sort, desc: !!s.desc, offset, limit };
      return s.path ? ctx.source.look({ path: s.path, at: s.at, ...o }) : ctx.source.tool({ id: s.tool, from: s.from || undefined, to: s.to || undefined, ...o });
    };

    // The strip of days keeps the same days however the list is narrowed, or a chosen part of it would move or go.
    const axes = new Map();
    async function steady(got, s) {
      if (s.path || !got) return got;
      const all = { id: s.tool, q: "", filters: {}, sort: "", desc: true, offset: 0, limit: 1 };
      if (!s.q && !Object.values(s.filters).some((v) => v && v.length)) { axes.set(s.tool, got.when || null); return got; }
      if (!axes.has(s.tool)) axes.set(s.tool, ((await ctx.source.tool(all)) || {}).when || null);
      const base = axes.get(s.tool), w = got.when, n = base && new Array(base.n.length).fill(0);
      if (!base || (w && w.from === base.from && w.step === base.step && w.n.length === n.length)) return got;
      let before = 0;
      const put = (t, k) => { const i = Math.floor((t - base.from) / base.step); if (i < 0) before += k; else n[Math.min(i, n.length - 1)] += k; };
      if (w && (w.before || w.step > base.step)) {
        // Its bars are too coarse to share out again, or some rows are only counted, so the times are read from the rows.
        const many = w.n.reduce((x, y) => x + y, w.before);
        if (many > SAVE_BY) return got;
        const rows = ((await ctx.source.tool({ ...all, q: s.q, filters: s.filters, limit: SAVE_BY })) || {}).rows || [], cols = got.columns || [];
        const fits = (list) => { const slots = list.map((t) => Math.floor((t - w.from) / w.step)); return list.length === many && slots.filter((i) => i < 0).length === w.before && Math.max(...slots) === w.n.length - 1; };
        const list = [(r) => r.t, ...cols.map((c, k) => (c.type === "time" ? (r) => r.cells[k] : null)).filter(Boolean)].map((of) => rows.map((r) => Number(of(r)) || 0).filter((t) => t > 0)).find(fits);
        if (!list) return got;
        for (const t of list) put(t, 1);
      } else if (w) w.n.forEach((k, i) => { if (k) put(w.from + (i + .5) * w.step, k); });
      return { ...got, when: { ...base, n, before } };
    }

    function update(next) {
      keep();
      const mine = !!asked && asked === keyOf(whole(next.state));
      ctx = next;
      state = whole(next.state);
      asked = "";
      if (!mine) { clearTimeout(typing); search.value = state.q; if (openDrop) openDrop.shut(); }
      const back = !mine || returning;
      returning = false;
      draw(back);
      return root;
    }

    async function draw(back) {
      const mine = ++turn, s = state, home = !s.tool && !s.path, spot = JSON.stringify([s.tool, s.path, s.at]), moved = spot !== place;
      const had = root.contains(document.activeElement) ? document.activeElement : null, key = keyOf(s);
      // Something that takes a moment says so. Something quick does not flicker.
      const slow = setTimeout(() => {
        root.classList.add("tk-busy");
        if (!tools || home) {
          if (!root.childElementCount) root.replaceChildren(el("div", { className: "tk-home" }, el("div", { className: "results-top" }, el("h2", {}, "Toolkit")), waiting(home ? "Laying out the days." : "Reading.")));
          return;
        }
        if (!moved) return;
        painted = "";
        place = null;
        frame();
        paintHead(null);
        clear();
        stage.replaceChildren(waiting(s.path ? "Opening the file." : "Reading the records."));
      }, 150);
      try {
        if (!tools) {
          const got = await ctx.source.toolkit();
          if (mine !== turn) return;
          tools = (got && got.tools) || [];
          axis = (got && got.days) || null;
          ready = !got || got.ready !== false;
          side.replaceChildren();
        }
        if (home) { paintHome(); painted = key; place = spot; if (back) restore(kept.get(key)); return; }
        came = s.tool;
        paintSide();
        const before = back ? kept.get(key) : null;
        const got = await steady(await ask(0, Math.min(SAVE_BY, Math.max(PAGE, before ? before.rows : 0)), s), s);
        if (mine !== turn) return;
        if (!got) throw new Error("Trawl cannot read this kind of file.");
        view = got;
        frame();
        if (moved || place === null) { dropAll(); paintHead(view); }
        paintCount();
        paintBar();
        paintStage(key);
        painted = key;
        place = spot;
        if (!s.path) last.set(s.tool, s);
        if (before) restore(before);
      } catch (e) {
        if (mine !== turn || (e && e.message === "Stopped")) return;
        failed(e);
      } finally {
        clearTimeout(slow);
        if (mine === turn) {
          root.classList.remove("tk-busy");
          // Coming back to the board, the keyboard is on the row that was opened.
          if (had && !root.contains(document.activeElement)) (root.contains(had) ? had : (home && [...root.querySelectorAll(".tk-lane")].find((b) => b.dataset.tool === came)) || root.querySelector("h2") || root).focus({ preventScroll: true });
        }
      }
    }
    function restore(was) {
      if (!was) return;
      if (list && was.open >= 0) list.open(was.open);
      if (was.top) requestAnimationFrame(() => { if (root.isConnected) scroller().scrollTop = was.top; });
    }
    function frame() {
      if (side.parentNode !== root) root.replaceChildren(side, viewer);
      viewer.classList.remove(...[0, 1, 2, 3, 4, 5, 6].map((n) => "q" + n));
      viewer.classList.add(hueOf(toolOf(state.tool)));
      const now = root.isConnected ? scroller() : null;
      if (now && now !== room) { if (room) measure.unobserve(room); room = now; measure.observe(room); }
    }
    function nameSearch(words) {
      const tool = toolOf(state.tool);
      search.placeholder = search.ariaLabel = words ? "Find in this file" : state.path ? "Search in this file" : tool ? "Search these " + several(tool.unit || "row") : "Search";
    }
    function clear() { list = reader = view = null; dropAll(); nameSearch(false); for (const n of [picks, order, hits, chips, times, shares]) n.replaceChildren(); scope.hidden = true; count.textContent = ""; save.hidden = true; }
    // The lanes with nothing in them yet, and a line going over them.
    const waiting = (words) => el("div", { className: "tk-wait", role: "status" }, el("p", {}, words), el("div", { ariaHidden: "true" }, el("i"), el("i"), el("i"), el("i"), el("i"), el("b")));
    function failed(e) {
      const said = el("div", { className: "tk-said", role: "alert" }, el("h3", {}, "This could not be read"), el("p", {}, String((e && e.message) || e || "No reason was given.")), el("button", { type: "button", className: "tk-next", onclick: () => draw(false) }, "Try again"));
      clear();
      painted = "";
      place = null;
      if (!tools) return root.replaceChildren(el("div", { className: "tk-home" }, el("div", { className: "results-top" }, el("h2", { tabIndex: -1 }, "Toolkit")), said));
      frame();
      paintHead(null);
      bar.hidden = true;
      stage.replaceChildren(said);
    }

    // ---------------------------------------------------------- choosing a tool

    // The questions in the order they came, each with the tools that have something.
    function groups() {
      const out = new Map();
      for (const t of tools) if (t.n) { if (!out.has(t.group)) out.set(t.group, []); out.get(t.group).push(t); }
      return [...out];
    }
    const filesIn = (t) => (Array.isArray(t.files) ? t.files.length : Number(t.files) || 0);
    const whyNone = (t) => t.why || (!ready ? (t.made ? `Read from the ${t.made}.` : "") : filesIn(t) ? "Read, and there were none." : t.made ? `This collection has no ${t.made}.` : "Not in this collection.");

    function paintSide() {
      const none = tools.filter((t) => !t.n);
      if (!side.childElementCount) {
        const button = (id, name, n, ...art) => { const b = el("button", { type: "button", onclick: () => jump({ tool: id }) }, ...art, el("span", {}, name), n === undefined ? "" : el("b", {}, num(n))); b.dataset.tool = id; return el("li", {}, b); };
        side.replaceChildren(el("ul", { className: "quick" }, button("", "All tools", undefined, icon("list"))),
          ...groups().flatMap(([group, here]) => [el("h3", {}, group), el("ul", { className: "quick" }, ...here.map((t) => button(t.id, t.name, t.n)))]),
          none.length ? el("details", { className: "tk-off" }, el("summary", {}, `Nothing here (${num(none.length)})`), el("ul", {}, ...none.map((t) => el("li", { title: whyNone(t) }, t.name)))) : "");
        picker.replaceChildren(el("option", { value: "" }, "All tools"), el("option", { value: "-", hidden: true }, "One file"),
          ...groups().map(([group, here]) => el("optgroup", { label: group }, ...here.map((t) => el("option", { value: t.id }, `${t.name} (${num(t.n)})`)))),
          none.length ? el("optgroup", { label: "Nothing here" }, ...none.map((t) => el("option", { value: t.id, disabled: true }, t.name))) : "");
      }
      for (const b of side.querySelectorAll("button")) {
        const on = !!state.tool && b.dataset.tool === state.tool;
        if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
        if (on && (b.offsetTop < side.scrollTop || b.offsetTop + b.offsetHeight > side.scrollTop + side.clientHeight)) side.scrollTop = b.offsetTop - side.clientHeight / 2;
      }
      picker.value = state.tool || (state.path ? "-" : "");
    }

    // ---------------------------------------------------------- the board

    // Every kind of record on the same days. A mark is a day with something from it, and pointing at a day reads
    // that day off every row at once: three kinds of record on one day is where to start reading.
    function paintHome() {
      const some = tools.some((t) => t.n), none = tools.filter((t) => !t.n), top = el("div", { className: "results-top" }, el("h2", { tabIndex: -1 }, "Toolkit"));
      const absent = !none.length ? "" : el("section", { className: "tk-none" }, el("h3", {}, some ? "Nothing here for" : "What a collection can hold"),
        el("dl", {}, ...none.map((t) => el("div", {}, el("dt", {}, t.name), el("dd", {}, whyNone(t))))));
      root.replaceChildren(el("div", { className: "tk-home" }, top, some
        ? el("p", { className: "tk-lead" }, axis ? "Everything this collection recorded, on the same days. A mark is a day with something in it, and taller means more. Days when several kinds light up together are the ones to read first: click a day to open it, or a row to see all of it."
          : "Everything this collection recorded. Click a row to open it.")
        : el("p", { className: "tk-lead" }, "There is nothing to open yet. Add a collection, or a few of its files, on the Evidence page, and what they hold is laid out here by day."),
      some ? board() : "", absent));
      clear();
    }

    function board() {
      const days = axis ? axis.n : 0, from = axis ? axis.from : 0, step = axis ? axis.step : DAY, at = (i) => ((i + .5) / days) * 100 + "%", lanes = [];
      const early = !!axis && tools.some((t) => t.days && t.days.before);
      // The day being read, along the top and down every row.
      const read = el("div", { className: "tk-read" }, el("b"), el("span")), flag = el("b", { className: "tk-flag", hidden: true }), dates = el("div", { className: "tk-dates-line", ariaHidden: "true" }), sum = el("span", { className: "tk-total" });
      const told = el("p", { className: "sr", role: "status" });
      const mondays = [];
      for (let i = 0; i < days; i++) if (new Date((from + i * step) * 1000).getUTCDay() === 1) mondays.push(i);
      mondays.forEach((i, k) => { const d = el("span", { className: k % 2 ? "odd" : "" }, shortDay(from + i * step)); d.style.left = at(i); dates.append(d); });
      dates.append(flag);
      const node = el("div", { className: "tk-board" + (early ? " tk-early" : "") }, axis ? el("div", { className: "tk-axis" }, read, el("span", { className: "tk-ago" }, early ? "Earlier" : ""), dates, sum) : "",
        ...groups().map(([group, here]) => el("section", { className: "tk-group " + hueOf(here[0]) }, el("h3", {}, group), ...here.map(lane))), told);

      function lane(t) {
        const d = axis && t.days && (t.days.before || t.days.after || t.days.n.some(Boolean)) ? t.days : null, marks = [], n = el("b", {}, num(t.n)), unit = el("small", {}, unitOf(t.n, t.unit));
        let strip;
        if (d) {
          const peak = Math.max(...d.n), inner = svg("svg", { y: "50%", overflow: "visible" }), band = svg("rect", { class: "tk-band", x: 0, y: 0, width: 100 / days + "%", height: "100%" });
          d.n.forEach((k, i) => {
            if (!k) return;
            // The root of the count: one record is still a dot beside a day of 150,000.
            const half = 14 * Math.sqrt((k - 1) / Math.max(peak - 1, 15));
            marks[i] = svg("line", { x1: at(i), x2: at(i), y1: -half.toFixed(2), y2: (half + .01).toFixed(2) });
            inner.append(marks[i]);
          });
          strip = svg("svg", { class: "tk-strip", "aria-hidden": "true" });
          strip.append(band, ...mondays.map((i) => svg("line", { class: "tk-rule", x1: at(i), x2: at(i), y1: 0, y2: "100%" })), inner);
          if (!marks.length) strip = el("span", { className: "tk-holds" }, d.newest ? `The newest is from ${dayOf(d.newest)}` : "");
        } else strip = el("span", { className: "tk-holds" }, t.what || "");
        const brief = d ? BRIEF[t.id] || t.what || "" : axis ? "Has no dates of its own" : BRIEF[t.id] || t.what || "";
        const b = el("button", { type: "button", className: "tk-lane" + (lanes.length % 2 ? "" : " odd") }, el("span", { className: "tk-name" }, el("b", {}, t.name), el("small", { title: t.what || "" }, brief)),
          el("span", { className: "tk-ago" }, d && d.before ? num(d.before) : ""), strip, el("span", { className: "tk-total" }, n, unit));
        b.ariaLabel = `${t.name}, ${counted(t.n, t.unit)}. ${brief}.` + (d && d.before ? ` ${num(d.before)} from before ${dayOf(from)}.` : "");
        b.dataset.tool = t.id;
        lanes.push({ t, d, b, n, unit, marks, band: d && marks.length ? strip.firstChild : null });
        return b;
      }

      let now = -1;
      function show(i) {
        if (i === now) return;
        for (const l of lanes) { if (l.marks[now]) l.marks[now].classList.remove("on"); if (l.marks[i]) l.marks[i].classList.add("on"); }
        now = i;
        const on = i >= 0, lit = lanes.filter((l) => l.d && l.d.n[i]);
        node.classList.toggle("tk-reading", on);
        for (const l of lanes) {
          const k = on ? (l.d ? l.d.n[i] : 0) : l.t.n;
          l.n.textContent = on && !k ? "\u2013" : num(k);
          l.unit.textContent = on && !k ? "" : unitOf(k, l.t.unit);
          l.b.classList.toggle("tk-dim", on && !k);
          if (l.band) l.band.setAttribute("x", on ? (i / days) * 100 + "%" : "0");
        }
        flag.hidden = !on;
        if (on) { flag.textContent = shortDay(from + i * step); flag.style.left = at(i); }
        read.firstChild.textContent = on ? longDay(from + i * step) : `${days} days`;
        read.lastChild.textContent = on ? (lit.length ? `${counted(lit.length, "kind")} of record` : "Nothing on this day") : `to ${longDay(from + (days - 1) * step)}`;
        sum.textContent = on ? "That day" : "All";
      }
      if (!axis) return node;
      show(-2);
      const dayAt = (x) => { const box = dates.getBoundingClientRect(), i = Math.floor((x - box.left) / box.width * days); return i >= 0 && i < days ? i : -1; };
      // The day someone means: on a phone a day is narrower than a finger, so the nearest one with something in it.
      const meant = (l, i) => (i < 0 || !l.d ? -1 : l.d.n[i] ? i : dates.clientWidth / days < 14 ? [i - 1, i + 1, i - 2, i + 2].find((k) => l.d.n[k]) ?? -1 : -1);
      node.onpointermove = (e) => { if (e.pointerType !== "touch") show(e.target.closest(".tk-lane, .tk-axis") ? dayAt(e.clientX) : -1); };
      node.onpointerleave = () => show(-1);
      node.addEventListener("focusout", (e) => { if (!node.contains(e.relatedTarget)) show(-1); });
      node.onkeydown = (e) => {
        const l = lanes.find((x) => x.b === document.activeElement);
        if (!l || e.altKey || e.ctrlKey || e.metaKey) return;
        const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key], next = { ArrowUp: -1, ArrowDown: 1 }[e.key];
        if (e.key === "Escape" && now >= 0) { show(-1); told.textContent = "All days"; return; }
        if (next && lanes[lanes.indexOf(l) + next]) { e.preventDefault(); lanes[lanes.indexOf(l) + next].b.focus(); return; }
        if (!by) return;
        e.preventDefault();
        show(Math.max(0, Math.min(days - 1, now < 0 ? (by < 0 ? days - 1 : 0) : now + by)));
        told.textContent = `${longDay(from + now * step)}: ${counted(l.d ? l.d.n[now] : 0, l.t.unit)}`;
      };
      node.onclick = (e) => {
        const l = lanes.find((x) => x.b.contains(e.target));
        if (!l) return;
        const i = meant(l, e.detail ? (e.target.closest(".tk-strip") ? dayAt(e.clientX) : -1) : now);
        if (i >= 0) jump({ tool: l.t.id, from: from + i * step, to: from + (i + 1) * step - 1 });
        else if (e.target.closest(".tk-ago") && l.d && l.d.before) jump({ tool: l.t.id, to: from - 1 });
        else jump({ tool: l.t.id });
      };
      return node;
    }

    // ---------------------------------------------------------- the top of the viewer

    function paintHead(v) {
      const tool = toolOf(state.tool), file = state.path.split(/[\\/]/).pop();
      bar.hidden = false;
      paintSide();
      // Inside a file, the heading is the key or the table that is open, and the line under it says of what.
      const deep = state.path && v && v.crumbs && v.crumbs.length > 1 ? text(v.crumbs[v.crumbs.length - 1].name) : "", [, folder] = split(state.path);
      title.replaceChildren(state.path ? deep || (v && v.title) || file : tool ? tool.name : "Toolkit", explain(state.path ? v && (v.learn || LEARN_OF[v.kind] || v.kind) : tool && tool.learn));
      // The way back: the list it was opened from, the file, and each step inside it.
      const way = [];
      if (state.path) {
        const { tool: id, path } = state, inside = v && v.crumbs && v.crumbs.length ? v.crumbs : [{ at: "", name: file }];
        way.push(tool ? [tool.name, () => toTool(id)] : ["All tools", () => jump({})], ...inside.map((c) => [c.name, () => jump({ tool: id, path, at: c.at })]));
      }
      crumbs.hidden = !way.length;
      crumbs.replaceChildren(...way.flatMap(([name, go], i) => [i ? el("span", { ariaHidden: "true" }, "\u203A") : "", i === way.length - 1 ? el("b", {}, name) : el("button", { type: "button", className: "link", onclick: go }, name)]).filter(Boolean));
      const files = !state.path && tool ? tool.files : null, many = !state.path && tool ? filesIn(tool) : 0;
      about.replaceChildren(
        ...(state.path ? [el("p", { className: "tk-from" }, deep ? ((v && v.title) || file) + ", " : "", folder ? (deep ? "in " : "In ") + folder : "")] : tool ? [el("p", {}, tool.what || "")] : []),
        ...(many && Array.isArray(files) ? [el("details", { className: "tk-files" }, el("summary", {}, many === 1 ? "Open the file it was read from" : `Open one of the ${num(many)} files it was read from`), el("ul", {}, ...files.slice(0, STEPS).map((f) => {
          const path = typeof f === "string" ? f : f.path || f.name;
          return el("li", {}, el("button", { type: "button", title: path, onclick: () => jump({ tool: tool.id, path }) }, ...nameFirst(path, "")));
        }), many > STEPS ? el("li", { className: "small" }, `And ${num(many - STEPS)} more, under Every file collected.`) : ""))] : []),
        ...notesOf(v));
    }
    const notesOf = (v) => {
      const notes = ((v && v.notes) || []).filter(Boolean), line = (n) => el("p", { className: "small" }, n);
      return notes.length > 3 ? [...notes.slice(0, 2).map(line), el("details", { className: "tk-files" }, el("summary", {}, `${num(notes.length - 2)} more notes`), ...notes.slice(2).map(line))] : notes.map(line);
    };
    const narrowed = (s = state) => !!(s.q || s.from || s.to || Object.values(s.filters).some((v) => v && v.length));
    const isText = (v) => typeof v.text === "string" && (!!v.text || !((v.columns || []).length || (v.branches || []).length));
    const rowsIn = (v) => (v.total === undefined || v.total === null ? (v.rows || []).length : v.total);
    const isKey = (v) => (v.columns || []).length === 3 && ["name", "type", "value"].every((id, k) => v.columns[k].id === id); // a registry key's values
    // Some logs do not say which time zone they are in, and their reader's note says so.
    const isUtc = () => !((view && view.notes) || []).some((n) => /which time zone/i.test(n));
    const unitNow = () => view.unit || (isKey(view) ? "value" : (view.columns || []).some((c) => c.id === "line") ? "line" : "") || ((!state.path && toolOf(state.tool)) || {}).unit || "row";

    function paintCount() {
      const tool = state.path ? null : toolOf(state.tool), n = rowsIn(view), all = tool && tool.n;
      count.textContent = isText(view) ? "" : narrowed() && all > n ? `${num(n)} of ${counted(all, tool.unit)}` : !n && (view.branches || []).length ? "" : counted(n, unitNow());
      save.hidden = isText(view) || !n;
    }

    // ---------------------------------------------------------- when, and what kind

    // How the rows are spread over time. Drag across it to look at part, or click one bar.
    const TALL = 56;
    const timed = () => !state.path && !isText(view) && view.when && view.when.n && view.when.n.length > 2;
    function ticksOf(from, to, most) {
      const span = to - from, out = [], step = [3600, 10800, 21600, 43200, DAY, 2 * DAY, 7 * DAY, 14 * DAY].find((x) => span / x <= most);
      if (step) {
        // Weeks are counted from a Monday, as on the board.
        for (let t = Math.ceil((from - 4 * DAY) / step) * step + (step >= 7 * DAY ? 4 * DAY : 0); t <= to; t += step) if (t >= from) out.push([t, t % DAY ? hour(t) : shortDay(t)]);
        return out;
      }
      const months = [1, 2, 3, 6, 12, 24, 60, 120].find((m) => span / (m * 30.44 * DAY) <= most) || 240, year = new Date(from * 1000).getUTCFullYear();
      for (let i = 0; i < 4000; i += months) {
        const t = Date.UTC(months >= 12 ? Math.floor(year / (months / 12)) * (months / 12) : year, i, 1) / 1000;
        if (t > to) break;
        if (t >= from) out.push([t, months >= 12 || new Date(t * 1000).getUTCMonth() === 0 ? String(new Date(t * 1000).getUTCFullYear()) : MONTH[new Date(t * 1000).getUTCMonth()].slice(0, 3)]);
      }
      return out;
    }
    function paintTimes() {
      if (!timed()) return times.replaceChildren();
      const w = view.when, n = w.n, many = n.length, across = times.clientWidth || 800, slot = across / many, thick = Math.max(1, Math.min(10, slot - 1)), peak = Math.max(...n, 1), end = w.from + many * w.step, unit = unitNow();
      const each = w.step < DAY ? (w.step === 3600 ? "by hour" : `every ${w.step / 3600} hours`) : w.step === DAY ? "by day" : w.step === 7 * DAY ? "by week" : w.step < 90 * DAY ? "by month" : "by year";
      const chosen = !!(state.from || state.to), slotOf = (t) => Math.max(0, Math.min(many - 1, Math.floor((t - w.from) / w.step)));
      const a = chosen ? (state.from ? slotOf(state.from) : 0) : -1, b = chosen ? (state.to ? slotOf(state.to) : many - 1) : -1, off = chosen && ((state.to && state.to < w.from) || state.from >= end);
      const toDates = () => { const d = drops.get("\ndates"); (d ? d.button : search).focus({ preventScroll: true }); };
      const line = el("div", { className: "inv-crumbs tk-span" }, ...(chosen
        ? [el("button", { type: "button", className: "link", onclick: () => { toDates(); move({ from: 0, to: 0 }); } }, "All dates"), el("span", { ariaHidden: "true" }, "\u203A"), el("b", {}, sayRange(state.from, state.to))]
        : [el("b", {}, "All dates"), el("small", {}, `${dayOf(w.from) === dayOf(end - 1) ? "all on " + longDay(w.from) : `${dayOf(w.from)} to ${dayOf(end - 1)}`}, ${each}`), el("small", { className: "tk-how" }, "Drag across to look at part of it, or click a bar")]),
      w.before && !(chosen && off) ? el("button", { type: "button", className: "link tk-older", onclick: () => { toDates(); move({ from: 0, to: w.from - 1 }); } }, `${num(w.before)} before ${dayOf(w.from)}`) : "");
      const strip = svg("svg", { class: "tk-time", height: TALL + 22, role: "img", "aria-label": `${counted(n.reduce((x, y) => x + y, 0), unit)} over time, ${dayOf(w.from)} to ${dayOf(end - 1)}. Use Dates to choose part of it.` });
      const brush = svg("rect", { class: "inv-brush", y: .75, height: TALL - .5, rx: 5, opacity: 0 });
      const box = (i, j) => { brush.setAttribute("x", (i * slot + .75).toFixed(1)); brush.setAttribute("width", Math.max(3, (j - i + 1) * slot - 1.5).toFixed(1)); brush.setAttribute("opacity", 1); };
      strip.append(svg("rect", { class: "tk-ground", x: 0, y: 0, width: across, height: TALL, rx: 6 }));
      let edge = -9;
      for (const [t, words] of ticksOf(w.from, end, Math.max(2, Math.floor(across / 84)))) {
        const x = (t - w.from) / w.step * slot + (w.step >= DAY && w.step <= 7 * DAY && t % DAY === 0 && slot > 7 ? slot / 2 : 0), half = wide(words, "12.5px Segoe UI") / 2 + 2, mid = Math.max(half, Math.min(across - half, x));
        strip.append(svg("line", { class: "tk-rule", x1: x.toFixed(1), x2: x.toFixed(1), y1: 0, y2: TALL }));
        if (mid - half < edge + 8) continue;
        strip.append(svg("text", { x: mid.toFixed(1), y: TALL + 17, "text-anchor": "middle" }, words));
        edge = mid + half;
      }
      n.forEach((k, i) => {
        const g = svg("g", { class: "tk-slot" + (chosen && (off || i < a || i > b) ? " out" : "") }), tall = k ? Math.max(4, Math.sqrt(k / peak) * (TALL - 8)) : 0;
        g.append(svg("rect", { class: "tk-over", x: (i * slot).toFixed(1), y: 0, width: slot.toFixed(1), height: TALL }));
        if (k) g.append(svg("rect", { class: "tk-tall", x: (i * slot + (slot - thick) / 2).toFixed(1), y: (TALL - tall).toFixed(1), width: thick.toFixed(1), height: tall.toFixed(1), rx: Math.min(3, thick / 2).toFixed(1) }));
        const t = w.from + i * w.step;
        V.tip(g, sayRange(t, t + w.step - 1), k ? counted(k, unit) : "Nothing");
        strip.append(g);
      });
      strip.append(brush);
      if (chosen && !off) box(a, b);
      // One bar, or the stretch from where the drag began to where it ended.
      let start = -1, over = -1;
      const at = (e) => { const r = strip.getBoundingClientRect(); return Math.max(0, Math.min(many - 1, Math.floor((e.clientX - r.left) / r.width * many))); };
      strip.onpointerdown = (e) => { if (e.button) return; start = over = at(e); strip.setPointerCapture(e.pointerId); e.preventDefault(); };
      strip.onpointermove = (e) => { if (start >= 0) { over = at(e); if (over !== start || strip.classList.contains("tk-pulling")) { strip.classList.add("tk-pulling"); box(Math.min(start, over), Math.max(start, over)); } } };
      strip.onpointercancel = () => { start = -1; paintTimes(); };
      strip.onpointerup = () => {
        if (start < 0) return;
        const i = Math.min(start, over), j = Math.max(start, over);
        start = -1;
        if (i === j && ((chosen && a === i && b === i) || !n[i])) { if (chosen) move({ from: 0, to: 0 }); return; }
        if (!i && j === many - 1) { if (chosen) move({ from: 0, to: 0 }); else paintTimes(); return; }
        move({ from: w.from + i * w.step, to: w.from + (j + 1) * w.step - 1 });
      };
      times.replaceChildren(line, strip);
    }

    // The first filter, when it has only a few choices, as one bar cut in proportion.
    const shared = (filters) => { const f = filters[0], all = f && choicesOf(f); return all && f.id === [...seen.keys()][0] && all.length > 1 && all.length <= PARTS && view.kind !== "registry" && (part === f.id || chosenOf(f.id).length || all.reduce((sum, o) => sum + (o.n || 0), 0) > 5) ? (part = f.id) : ""; };
    // A choice stays in the list when nothing matches it any more, so it can be taken off again.
    const choicesOf = (f) => { const known = new Set((f.options || []).map((o) => String(o.value))); return [...(f.options || []), ...chosenOf(f.id).filter((v) => !known.has(v)).map((v) => ({ value: v, label: labelOf(f.id, v), n: 0 }))]; };
    function paintShares(filters) {
      const id = shared(filters);
      if (!id) return shares.replaceChildren();
      const f = filters[0], all = choicesOf(f), on = chosenOf(id), held = shares.contains(document.activeElement) ? document.activeElement.dataset.value : undefined;
      const flip = (v) => choose(id, on.includes(v) ? on.filter((x) => x !== v) : [...on, v]);
      const total = all.reduce((sum, o) => sum + (o.n || 0), 0), cls = (o, i) => `s${i}` + (on.length && !on.includes(String(o.value)) ? " out" : "");
      shares.ariaLabel = f.label;
      shares.replaceChildren(el("div", { className: "tk-share", ariaHidden: "true" }, ...all.filter((o) => o.n).map((o) => {
        const p = el("span", { className: cls(o, all.indexOf(o)), onclick: () => flip(String(o.value)) });
        p.style.flexGrow = o.n;
        return V.tip(p, nameOf(o), `${counted(o.n, unitNow())}, ${Math.round(o.n / total * 100) || "under 1"}%`);
      })), el("div", { className: "tk-keys" }, el("b", {}, f.label), ...all.map((o, i) => {
        const b = el("button", { type: "button", ariaPressed: String(on.includes(String(o.value))), onclick: () => flip(String(o.value)) }, el("i", { className: cls(o, i) }), el("span", {}, nameOf(o)), el("small", {}, num(o.n || 0)));
        b.dataset.value = String(o.value);
        return b;
      })));
      if (held !== undefined) [...shares.querySelectorAll("button")].find((b) => b.dataset.value === held)?.focus({ preventScroll: true });
    }

    // ---------------------------------------------------------- search and filters

    function dropper(cls) {
      const words = el("span"), button = el("button", { type: "button", className: "tk-pick", ariaExpanded: "false" }, words, icon("chevron"));
      const drop = el("div", { className: "tk-drop " + (cls || ""), role: "group", hidden: true }), box = el("div", { className: "tk-filter" }, button, drop);
      const me = { box, button, drop, words, fill() {}, shut(back) {
        if (drop.hidden) return;
        drop.hidden = true;
        button.ariaExpanded = "false";
        if (openDrop === me) openDrop = null;
        if (back) button.focus();
      } };
      button.onclick = () => {
        if (!drop.hidden) return me.shut();
        if (openDrop) openDrop.shut();
        openDrop = me;
        me.fill();
        drop.hidden = false;
        button.ariaExpanded = "true";
        drop.classList.remove("flip");
        drop.classList.toggle("flip", drop.getBoundingClientRect().right > viewer.getBoundingClientRect().right);
        drop.scrollIntoView({ block: "nearest" });
      };
      box.onkeydown = (e) => { if (e.key === "Escape" && !drop.hidden) { e.stopPropagation(); me.shut(true); } };
      box.addEventListener("focusout", (e) => { if (e.relatedTarget && !box.contains(e.relatedTarget)) me.shut(); });
      return me;
    }
    const chosenOf = (id) => (state.filters[id] || []).map(String);
    const choose = (id, values) => { const filters = { ...state.filters, [id]: values }; if (!values.length) delete filters[id]; move({ filters }); };
    const nameOf = (o) => text(o.label) || String(o.value) || "(blank)";
    const labelOf = (id, value) => labels.get(state.tool + "\n" + id + "\n" + value) || value || "(blank)";

    // One filter: a button, and under it everything there is to tick, with how many rows each has.
    function filterDrop(id) {
      const me = dropper(), name = el("b"), none = el("button", { type: "button", className: "link", onclick: () => { me.button.focus(); choose(id, []); } }, "Clear");
      const find = el("input", { type: "search", spellcheck: false, autocomplete: "off", placeholder: "Find one", oninput: () => me.fill() }), options = el("ul"), rest = el("p", { className: "small" });
      let f = { options: [] };
      find.onkeydown = (e) => { if (e.key === "Enter") e.preventDefault(); };
      me.drop.append(el("div", { className: "tk-drop-top" }, name, none), find, options, rest);
      me.set = (next) => {
        f = next;
        for (const o of f.options || []) labels.set(state.tool + "\n" + id + "\n" + o.value, nameOf(o));
        const on = chosenOf(id);
        name.textContent = me.drop.ariaLabel = f.label;
        find.ariaLabel = "Find in " + f.label;
        me.words.textContent = f.label + (on.length ? `: ${num(on.length)}` : "");
        me.button.classList.toggle("set", !!on.length);
        if (!me.drop.hidden) me.fill();
      };
      me.fill = () => {
        const held = options.contains(document.activeElement) ? document.activeElement.value : null, top = options.scrollTop, on = chosenOf(id);
        const known = new Set((f.options || []).map((o) => String(o.value)));
        // A choice stays in the list when nothing matches it any more, so it can be taken off again.
        const all = [...on.filter((v) => !known.has(v)).map((v) => ({ value: v, label: labelOf(id, v), n: 0 })), ...(f.options || [])];
        const want = find.value.trim().toLowerCase(), hit = want ? all.filter((o) => nameOf(o).toLowerCase().includes(want)) : all;
        find.hidden = all.length <= MANY;
        none.hidden = !on.length;
        options.replaceChildren(...hit.slice(0, OPTIONS).map((o) => {
          const box = el("input", { type: "checkbox", value: String(o.value), checked: on.includes(String(o.value)), onchange: () => {
            const now = chosenOf(id);
            choose(id, box.checked ? [...now, box.value] : now.filter((v) => v !== box.value));
          } });
          return el("li", {}, el("label", { className: o.n ? "" : "tk-zero" }, box, el("span", {}, nameOf(o)), o.n === undefined ? "" : el("b", {}, num(o.n))));
        }));
        rest.hidden = hit.length > 0 && hit.length <= OPTIONS;
        rest.textContent = hit.length ? `${num(hit.length - OPTIONS)} more. Type to find one.` : "None of these match.";
        options.scrollTop = top;
        if (held !== null) [...options.querySelectorAll("input")].find((b) => b.value === held)?.focus({ preventScroll: true });
      };
      return me;
    }
    // The days to look between. Both are whole days, UTC.
    function datesDrop() {
      const me = dropper("tk-dates"), day = (t) => (t ? stamp(t).slice(0, 10) : "");
      const read = (box, late) => { const ms = V.timeOf(box.value); return ms === null ? 0 : ms / 1000 + (late ? 86399 : 0); };
      const from = el("input", { type: "date" }), to = el("input", { type: "date" }), none = el("button", { type: "button", className: "link", onclick: () => { me.button.focus(); move({ from: 0, to: 0 }); } }, "Clear");
      from.onchange = to.onchange = () => { const a = read(from), b = read(to, true); if (a !== state.from || b !== state.to) move({ from: a, to: b }); };
      me.drop.ariaLabel = "Dates";
      me.drop.append(el("div", { className: "tk-drop-top" }, el("b", {}, "Between two days"), none), el("label", {}, "First day", from), el("label", {}, "Last day", to), el("p", { className: "small" }, "Days are UTC. Leave one empty for no limit."));
      me.set = () => {
        me.words.textContent = "Dates";
        me.button.classList.toggle("set", !!(state.from || state.to));
        if (!me.drop.contains(document.activeElement)) { from.value = day(state.from); to.value = day(state.to); }
        none.hidden = !state.from && !state.to;
      };
      return me;
    }
    function dropAll() { for (const d of drops.values()) { d.shut(); d.box.remove(); } drops.clear(); seen.clear(); part = ""; }

    const seen = new Map(); // the filters this list has had, so a button does not come and go as the list is narrowed
    let part = "";
    function paintBar() {
      const words = isText(view);
      nameSearch(words);
      const filters = words ? [] : (view.filters || []).filter((f) => (f.options || []).length > 1 || chosenOf(f.id).length);
      for (const f of filters) seen.set(f.id, f.label);
      const wanted = words ? [] : [...seen.keys()];
      if (!words && !state.path && (state.from || state.to || (view.columns || []).some((c) => c.type === "time"))) wanted.push("\ndates");
      for (const [id, d] of drops) if (!wanted.includes(id)) { d.shut(); d.box.remove(); drops.delete(id); }
      wanted.forEach((id, i) => {
        if (!drops.has(id)) drops.set(id, id === "\ndates" ? datesDrop() : filterDrop(id));
        const d = drops.get(id);
        if (picks.children[i] !== d.box) picks.insertBefore(d.box, picks.children[i] || null);
        const f = filters.find((x) => x.id === id);
        d.set(f || { id, label: seen.get(id), options: [] });
        d.button.disabled = id !== "\ndates" && !f;
      });
      const cuts = Object.values(state.filters).filter((v) => v && v.length).length + (state.from || state.to ? 1 : 0) + (state.q ? 1 : 0);
      all.hidden = words || cuts < 2;
      // A short table needs no search box, but one that has been used must stay to be cleared.
      bar.hidden = words ? !view.text : !narrowed() && !(view.branches || []).length && (!rowsIn(view) || (!wanted.length && rowsIn(view) < 6));
      paintTimes();
      paintShares(filters);
      scope.hidden = !times.childElementCount && !shares.childElementCount;
      paintChips(filters);
      paintOrder();
    }
    // What has been chosen, each one a click from being taken off. What the strip and the bar show as chosen is not said again.
    function paintChips(filters) {
      const chip = (words, off, drop) => el("button", { type: "button", className: "chip", title: "Take this filter off", onclick: () => { (drop ? drop.button : search).focus({ preventScroll: true }); off(); } }, el("span", {}, words), icon("close")), out = [];
      const cut = shared(filters), dated = state.from || state.to;
      for (const f of filters) {
        if (f.id === cut) continue;
        const on = chosenOf(f.id), d = drops.get(f.id);
        if (on.length > 4) out.push(chip(`${f.label}: ${num(on.length)} chosen`, () => choose(f.id, []), d));
        else for (const v of on) out.push(chip(`${f.label}: ${labelOf(f.id, v)}`, () => choose(f.id, chosenOf(f.id).filter((x) => x !== v)), d));
      }
      if (dated && !timed()) out.push(chip(sayRange(state.from, state.to), () => move({ from: 0, to: 0 }), drops.get("\ndates")));
      chips.replaceChildren(...out);
    }
    const wipe = () => { search.value = ""; if (openDrop) openDrop.shut(); move({ q: "", filters: {}, from: 0, to: 0 }); };
    // The order, as a list to pick from: only seen where there are no column headings to click.
    const startsDown = (c) => ["time", "size", "number"].includes(c.type);
    const sortedBy = () => (state.sort ? [state.sort, state.desc] : [view.sort || "", view.desc !== false]);
    function paintOrder() {
      const cols = (view.columns || []).filter((c) => c.sort !== false), [by, down] = sortedBy();
      if (isText(view) || cols.length < 2) return order.replaceChildren();
      const words = (c, desc) => c.label + (c.type === "time" ? (desc ? ", newest first" : ", oldest first") : startsDown(c) ? (desc ? ", largest first" : ", smallest first") : desc ? ", Z to A" : ", A to Z");
      const pick = el("select", { onchange: () => { const [id, d] = JSON.parse(pick.value); move({ sort: id, desc: d }); } }, by ? "" : el("option", { value: "" }, "As it was read"),
        ...cols.flatMap((c) => [startsDown(c), !startsDown(c)].map((d) => el("option", { value: JSON.stringify([c.id, d]) }, words(c, d)))));
      pick.value = by ? JSON.stringify([by, !!down]) : "";
      order.replaceChildren("Sort ", pick);
    }

    // ---------------------------------------------------------- what was found

    function paintStage(key) {
      if (isText(view)) {
        list = null;
        if (!view.text) { reader = null; hits.replaceChildren(); return stage.replaceChildren(el("div", { className: "tk-said" }, el("h3", {}, "This file is empty"), el("p", {}, "It was collected, and there is nothing in it."))); }
        if (reader && reader.text === view.text && stage.contains(reader.node)) return reader.find(state.q);
        reader = textReader(view.text);
        stage.replaceChildren(reader.node);
        return reader.find(state.q);
      }
      reader = null;
      hits.replaceChildren();
      const branches = view.branches || [], rows = view.rows || [], up = view.crumbs && view.crumbs.length > 1 ? view.crumbs[view.crumbs.length - 2] : null;
      const steps = branches.length || up ? stepList(branches, up) : "";
      if (rows.length) { list = table(rows, key); stage.replaceChildren(el("div", { className: steps ? "tk-split" : "" }, steps, list.node)); return list.fit(); }
      list = null;
      const clearing = () => { search.focus({ preventScroll: true }); wipe(); };
      const why = narrowed() ? el("div", { className: "tk-said" }, el("h3", {}, "Nothing here matches"), el("p", {}, sayNarrowed()), el("button", { type: "button", className: "tk-next", onclick: clearing }, "Show everything"))
        : branches.length ? "" : el("div", { className: "tk-said" }, ...(up ? [el("p", {}, "No values are kept at this level.")] : state.path || !toolOf(state.tool) ? [el("p", {}, "There is nothing in here.")] : [el("h3", {}, "Nothing here"), el("p", {}, whyNone(toolOf(state.tool)))]));
      stage.replaceChildren(el("div", { className: steps && why ? "tk-split" : "" }, steps, why));
    }
    // What was asked for, for when it finds nothing.
    function sayNarrowed() {
      const said = [];
      if (state.q) said.push(`\u201c${state.q}\u201d`);
      for (const f of view.filters || []) { const on = chosenOf(f.id); if (on.length) said.push(`${f.label}: ${on.length > 3 ? num(on.length) + " chosen" : on.map((v) => labelOf(f.id, v)).join(" or ")}`); }
      if (state.from || state.to) said.push(sayRange(state.from, state.to));
      return "Looked for " + said.join(", with ") + ".";
    }

    // What can be stepped into from here: the keys of a hive, the tables of a database.
    function stepList(branches, up) {
      const go = (at) => jump({ tool: state.tool, path: state.path, at }), box = el("div", { className: "tk-shelves" });
      const find = branches.length > MANY ? el("input", { type: "search", spellcheck: false, autocomplete: "off", placeholder: "Find by name", ariaLabel: "Find by name in this list" }) : "";
      const shelves = new Map();
      for (const b of branches) { const g = b.group || ""; if (!shelves.has(g)) shelves.set(g, []); shelves.get(g).push(b); }
      const opened = new Set();
      const paint = () => {
        const want = find ? find.value.trim().toLowerCase() : "", out = [];
        for (const [group, all] of shelves) {
          const hit = want ? all.filter((b) => text(b.name).toLowerCase().includes(want) || (group && text(b.note).toLowerCase().includes(want))) : all, most = opened.has(group) ? Infinity : STEPS, told = !!group && all.some((b) => text(b.note).length > 14);
          if (!hit.length) continue;
          out.push(el("section", { className: told ? "tk-told" : "" }, el("h3", {}, group || "Inside", " ", el("small", {}, num(hit.length))),
            el("ul", {}, ...hit.slice(0, most).map((b) => el("li", {}, el("button", { type: "button", onclick: () => go(b.at), title: isTime(b.t || 0) ? "Last changed " + inFull(b.t, "time") : "" }, el("span", {}, ...marked(text(b.name), want)), b.note ? el("small", {}, b.note) : "")))),
            hit.length > most ? el("button", { type: "button", className: "link", onclick: () => { opened.add(group); paint(); } }, `Show all ${num(hit.length)}`) : ""));
        }
        box.replaceChildren(...(out.length ? out : want ? [el("p", { className: "small" }, "None of these match.")] : []));
      };
      if (find) find.oninput = paint;
      paint();
      return el("nav", { className: "tk-steps", ariaLabel: "Step into" },
        up || find ? el("div", { className: "tk-steps-top" }, up ? el("button", { type: "button", className: "tk-up", onclick: () => go(up.at) }, icon("up"), el("span", {}, "Up to " + up.name)) : "", find) : "", box);
    }

    // ---------------------------------------------------------- the table

    // A number worth a bar behind it: how much was sent, how often it ran, how big it is. Not an event's number or a place in a list.
    const amount = (c) => c.type === "size" || (c.type === "number" && /^(?:runs|times|times opened|visits|sent|received|hours|count|rows|requests|records|size)$/i.test(c.label));
    function table(first, key) {
      const cols = view.columns || [], v = view, rows = [], lines = [], q = state.q, [by, down] = sortedBy();
      const values = isKey(view);
      const dated = cols.findIndex((c) => c.id === by && c.type === "time"), heavy = cols.findIndex(amount);
      const right = (c) => (c.type === "size" || c.type === "number" ? "n" : "");
      const group = el("colgroup", {}, el("col"), ...cols.map(() => el("col")), el("col")), body = el("tbody", { role: "rowgroup" });
      const heads = cols.map((c) => {
        const th = el("th", { scope: "col", role: "columnheader", className: right(c) }), on = by === c.id, words = [c.label, c.type === "time" && !/utc/i.test(c.label) && isUtc() ? el("small", {}, "UTC") : ""];
        if (on) th.setAttribute("aria-sort", down ? "descending" : "ascending");
        if (c.sort === false) th.append(...words.filter(Boolean));
        else {
          const b = el("button", { type: "button", onclick: () => { sorting = c.id; move({ sort: c.id, desc: on ? !down : startsDown(c) }); } }, ...words, el("i", { className: "arrow", ariaHidden: "true" }, on ? (down ? "\u25BC" : "\u25B2") : ""));
          th.append(b);
          if (sorting === c.id) { sorting = ""; requestAnimationFrame(() => { if (b.isConnected) b.focus({ preventScroll: true }); }); }
        }
        return th;
      });
      const grid = el("table", { className: "tk-table" + (values ? " tk-values" : ""), role: "table" }, group, el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, el("td", { className: "tk-edge" }), ...heads, el("th", { className: "tk-open", ariaLabel: "Open" }))), body);
      const button = el("button", { type: "button", className: "tk-next" }), said = el("span", { className: "small" }), hint = el("p", { className: "small", hidden: true });
      const node = el("div", { className: "tk-list" }, hint, grid, el("div", { className: "tk-foot" }, button, said));
      let shown = cols.map(() => true), open = -1, panel = null, columns = [], cards = false;
      const paths = [], bars = [], days = [];
      let largest = 0;

      // The name first and then its folder. Where another column already has the name, only the folder is left to say.
      function pathCell(row, k) {
        const path = text(row.cells[k]), [name, folder] = split(path), low = name.toLowerCase();
        const twin = cols.some((c, j) => j !== k && c.type === "text" && text(row.cells[j]).toLowerCase() === low), only = twin || cols[k].id === "folder";
        const rest = twin ? folder : only ? path : folder, dir = rest ? el("span", { className: "tk-dir" + (shouts(rest) ? " tk-caps" : "") }) : twin ? el("span", { className: "tk-dir" }, "Top folder") : null;
        const cell = el("span", { className: "tk-path", title: path }, only ? "" : el("span", { className: "tk-base" }, ...marked(name, q)), dir);
        paths.push({ k, cell, dir, rest, name: only ? "" : name });
        return cell;
      }
      let family = "";
      function fitPaths(from = 0) {
        if (!family) family = getComputedStyle(grid).fontFamily;
        for (const p of paths.slice(from)) {
          if (!p.rest) continue;
          const width = columns[p.k] || 0, two = cards || (p.name && width < 330);
          p.cell.classList.toggle("tk-two", !!two);
          const room = cards ? grid.clientWidth - 52 : width - 22 - (p.name && !two ? wide(p.name, "15px " + family) + 14 : 0), font = (shouts(p.rest) ? "12.5px " : "14px ") + family;
          const less = shorten(p.rest, Math.max(room, 60), font), low = q.toLowerCase();
          if (p.less === less) continue;
          p.less = less;
          // When what was searched for is in the part taken out, the gap is what gets marked.
          p.dir.replaceChildren(...(low && less !== p.rest && p.rest.toLowerCase().includes(low) && !less.toLowerCase().includes(low) ? less.split("\u2026").flatMap((x, i) => (i ? [el("mark", {}, "\u2026"), x] : [x])) : marked(less, q)));
        }
      }

      function add(more) {
        const from = paths.length;
        for (const row of more) {
          const cells = row.cells || (row.cells = []), i = rows.length, name = cols.map((c, k) => (nothing(cells[k], c.type) ? "" : inFull(cells[k], c.type))).find(Boolean) || "row " + (i + 1);
          if (dated >= 0) {
            const t = cells[dated], day = isTime(t) ? Math.floor(t / DAY) : null;
            if (!days.length || days[days.length - 1].day !== day) {
              const n = el("small"), cell = el("th", { role: "rowheader", colSpan: cols.length + 2 }, el("span", {}, day === null ? "No date" : longDay(t)), n);
              days.push({ day, n, rows: 0, cell });
              body.append(el("tr", { className: "tk-day", role: "row" }, cell));
            }
            days[days.length - 1].rows++;
          }
          const twist = el("button", { type: "button", className: "tk-twist", ariaExpanded: "false", ariaLabel: "Everything about " + name.slice(0, 80), tabIndex: i ? -1 : 0 }, icon("chevron"));
          const why = row.mark ? text(row.mark) : "";
          const line = el("tr", { role: "row" }, el("td", { role: "cell", className: "tk-edge" }, why ? el("i", { className: "tk-mark", title: why.includes(" ") ? why : "Worth a look" }, el("span", { className: "sr" }, why.includes(" ") ? why : "Worth a look")) : ""), ...cols.map((c, k) => {
            const none = nothing(cells[k], c.type), td = el("td", { role: "cell", className: `${right(c)} k-${c.type}`.trim(), hidden: !shown[k] }, c.type === "path" && !none ? pathCell(row, k) : cellOf(cells[k], c.type, q, k === dated));
            if (k === heavy && isNumber(cells[k]) && Number(cells[k]) > 0) { const b = el("i", { className: "tk-bulk" }); td.prepend(b); bars.push([b, Number(cells[k])]); largest = Math.max(largest, Number(cells[k])); }
            td.dataset.label = c.label;
            return td;
          }), el("td", { role: "cell", className: "tk-open" }, twist));
          line.dataset.i = i;
          rows.push(row);
          lines.push(line);
          body.append(line);
        }
        for (const [b, n] of bars) { b.hidden = n < largest * .02; b.style.width = n / largest * 100 + "%"; }
        for (const d of days) d.n.textContent = `${counted(d.rows, unitNow())} shown`;
        if (columns.length) { fitPaths(from); for (const d of days) d.cell.colSpan = shown.filter(Boolean).length + 2; }
        const total = Math.max(rowsIn(v), rows.length), left = total - rows.length;
        button.hidden = !left || !more.length;
        button.textContent = left > PAGE ? `Show ${PAGE} more` : `Show the last ${num(left)}`;
        said.textContent = left ? `${num(rows.length)} of ${num(total)} shown` : "";
      }
      button.onclick = async () => {
        button.disabled = true;
        try {
          const from = rows.length, got = await ask(from, PAGE);
          if (painted !== key || !node.isConnected) return;
          add((got && got.rows) || []);
          if (button.hidden && lines[from]) lines[from].querySelector("button").focus({ preventScroll: true });
        } catch (e) { if (e && e.message !== "Stopped") say(e.message); } finally { button.disabled = false; }
      };

      // How wide each column is. A time or a number takes what it needs, and words share the rest by how long they
      // are. Columns that do not fit are left off from the end: a row's panel has all of them.
      const FIXED = { time: 182, size: 104, number: 88 }, EDGES = 58;
      let typical = null, head = null;
      function gauge() {
        family = getComputedStyle(grid).fontFamily;
        head = cols.map((c) => wide(c.label, "600 14px " + family) + 38 + (c.type === "time" ? 30 : 0));
        typical = cols.map((c, k) => {
          if (FIXED[c.type]) return 0;
          const font = c.type === "code" ? "13px Consolas, monospace" : "15px " + family, all = first.slice(0, PAGE).map((r) => wide(text((r.cells || [])[k]).slice(0, 160), font)).sort((a, b) => a - b);
          return (all[Math.floor(all.length * 0.92)] || 0) + 26;
        });
      }
      const fixed = (k) => (k === dated ? 96 : FIXED[cols[k].type]);
      function fit() {
        const across = node.clientWidth;
        if (!across) return;
        if (!typical) gauge();
        const least = cols.map((c, k) => !c.label ? 0 : Math.max(head[k], fixed(k) || Math.min(Math.max(90, typical[k]), { path: 220, code: 230 }[c.type] || 170)));
        const want = cols.map((c, k) => (FIXED[c.type] ? least[k] : Math.max(least[k], Math.min(typical[k], 640))));
        let last = cols.length, sum = EDGES + least.reduce((a, b) => a + b, 0);
        cards = !values && across < CARDS && sum > across;
        grid.classList.toggle("tk-cards", cards);
        root.classList.toggle("tk-narrow", cards || values);
        while (!cards && !values && last > 2 && sum > across) sum -= least[--last];
        if (cards) last = Math.min(cols.length, 6);
        shown = cols.map((c, k) => k < last && !!c.label); // a column with no heading is only an order
        const spare = Math.max(0, across - sum), wish = want.map((w, k) => (k < last ? w - least[k] : 0)), wished = wish.reduce((a, b) => a + b, 0), share = wished ? Math.min(1, spare / wished) : 0;
        const over = spare - wished * share, flex = cols.map((c, k) => (k < last && !FIXED[c.type] ? want[k] : 0)), flexed = flex.reduce((a, b) => a + b, 0);
        columns = cols.map((c, k) => (shown[k] ? Math.floor(least[k] + wish[k] * share + (flexed ? over * flex[k] / flexed : 0)) : 0));
        cols.forEach((c, k) => {
          group.children[k + 1].hidden = heads[k].hidden = !shown[k];
          group.children[k + 1].style.width = columns[k] + "px";
        });
        for (const line of lines) shown.forEach((on, k) => { line.children[k + 1].hidden = !on; });
        const span = shown.filter(Boolean).length + 2;
        for (const d of days) d.cell.colSpan = span;
        if (panel) panel.firstChild.colSpan = span;
        fitPaths();
        node.style.setProperty("--tk-head", (cards || values ? 0 : grid.tHead.offsetHeight) + "px");
        const off = cols.filter((c, k) => !shown[k] && c.label).map((c) => c.label);
        hint.hidden = !off.length || cards;
        hint.textContent = `Left out to fit: ${off.length > 4 ? num(off.length) + " more columns" : off.join(", ")}. Open a row to see ${off.length === 1 ? "it" : "them"}.`;
      }
      // What stays at the top of the list while it scrolls: the headings, and the day.
      const above = () => (parseFloat(node.style.getPropertyValue("--tk-head")) || 0) + (days.length ? days[0].cell.offsetHeight : 0);

      // Open a row, and close the one that was. The row that was clicked stays where it is on the screen.
      function flip(i) {
        const line = lines[i], pane = scroller(), was = line.getBoundingClientRect().top, same = open === i;
        if (panel) { panel.remove(); lines[open].classList.remove("chosen"); lines[open].querySelector(".tk-twist").ariaExpanded = "false"; }
        panel = null;
        open = -1;
        if (!same) {
          open = i;
          line.classList.add("chosen");
          line.querySelector(".tk-twist").ariaExpanded = "true";
          panel = el("tr", { className: "tk-more", role: "row" }, el("td", { role: "cell", colSpan: shown.filter(Boolean).length + 2 }, rowPanel(rows[i], cols, dated)));
          line.after(panel);
        }
        pane.scrollTop += line.getBoundingClientRect().top - was;
        if (panel) {
          const box = pane === document.scrollingElement ? { top: 0, bottom: innerHeight } : pane.getBoundingClientRect(), below = panel.getBoundingClientRect().bottom - box.bottom + 12, spare = line.getBoundingClientRect().top - box.top - above() - 6;
          if (below > 0 && spare > 0) pane.scrollTop += Math.min(below, spare);
        }
      }
      const at = (e) => { const line = e.target.closest("tr"); return line && line.dataset.i !== undefined ? Number(line.dataset.i) : -1; };
      body.onclick = (e) => {
        const i = at(e);
        // Marking some words to copy is not a click on the row, and the second half of a double click is not another.
        if (i < 0 || e.detail > 1 || (e.detail && String(getSelection()))) return;
        tabTo(i);
        flip(i);
      };
      body.ondblclick = (e) => { const i = at(e); if (i >= 0) follow(rows[i]); };
      // One row is a stop for the Tab key, and the arrows go from row to row.
      let stop = 0;
      function tabTo(i) { lines[stop].querySelector(".tk-twist").tabIndex = -1; stop = i; lines[i].querySelector(".tk-twist").tabIndex = 0; }
      body.onkeydown = (e) => {
        if (e.key === "Escape" && open >= 0) { const was = open; flip(was); tabTo(was); lines[was].querySelector(".tk-twist").focus(); return; }
        if (!e.target.classList.contains("tk-twist")) return;
        const i = at(e), to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: lines.length - 1 }[e.key];
        if (to === undefined || !lines[to]) return;
        e.preventDefault();
        tabTo(to);
        const twist = lines[to].querySelector(".tk-twist"), pane = scroller();
        twist.focus({ preventScroll: true });
        lines[to].scrollIntoView({ block: "nearest" });
        // The headings stay at the top, so a row must not stop underneath them.
        const box = pane === document.scrollingElement ? 0 : pane.getBoundingClientRect().top, under = box + above() - lines[to].getBoundingClientRect().top;
        if (under > 0) pane.scrollTop -= under;
      };
      add(first);
      V.resized(node, fit);
      return { node, fit, count: () => rows.length, opened: () => open, open: (i) => { if (lines[i]) { tabTo(i); flip(i); } } };
    }
    let sorting = "";

    // Everything a row says. What it is, when, who and where come first, then what can be done with it, then the rest.
    const TIMES = /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d(?::\d\d)?(?: UTC)?$/, HASH = /^(?:0x)?[0-9a-f]{24,}$/i;
    function rowPanel(row, cols, dated) {
      const cells = row.cells || [], q = state.q, facts = [...cols.map((c, k) => ({ id: c.id, label: c.label, value: cells[k], type: c.type })), ...(row.more || []).map((x) => ({ ...x, id: "" }))].filter((x) => x.label && !nothing(x.value, x.type));
      const same = (a, b) => text(a).toLowerCase() === text(b).toLowerCase(), take = (test) => { const i = facts.findIndex(test); return i < 0 ? null : facts.splice(i, 1)[0]; };
      // The time it is listed by, or the one it carries.
      const when = (dated >= 0 && take((x) => x.id === cols[dated].id && x.type === "time")) || take((x) => x.type === "time" && Number(x.value) === Number(row.t)) || take((x) => x.type === "time" && x.id);
      const who = take((x) => x.id === "who" || x.id === "account" || /^account$/i.test(x.label));
      const what = take((x) => x.id === "what");
      let head = take((x) => x.id === "name") || (row.name ? { value: row.name, type: "text" } : null) || take((x) => ["name", "page", "path", "title", "text", "label", "k", "command", "file", "program"].includes(x.id)) || what || take((x) => x.id && x.type !== "size" && x.type !== "number") || { value: "This row", type: "text" }, folder = row.folder || "";
      if (head.type === "path") { const [name, dir] = split(text(head.value)); head = { value: name, type: "text" }; folder = folder || dir; }
      // Nothing is said twice.
      for (let i = facts.length - 1; i >= 0; i--) if (same(facts[i].value, head.value) || (folder && (same(facts[i].value, folder) || (facts[i].type === "path" && same(facts[i].value, folder + "\\" + head.value)))) || facts.findIndex((x) => x.label === facts[i].label && same(x.value, facts[i].value)) < i) facts.splice(i, 1);
      const why = row.mark ? text(row.mark) : "";
      const act = (words, run, cls = "") => el("button", { type: "button", className: cls, onclick: run }, words), acts = [];
      if (row.open) acts.push(act("Open this file", () => follow(row), "main-button"));
      else if (state.path && nextAt(row)) acts.push(act("Step in", () => follow(row), "main-button"));
      if (row.name && ctx.findFile) acts.push(act("Show in folders", () => { keep(); ctx.findFile({ folder: row.folder || "", name: row.name }); }));
      if (isTime(row.t || 0) && ctx.showTime) acts.push(act("Show on the time line", () => { keep(); ctx.showTime(Number(row.t)); }));
      const full = (v, type) => (type === "time" && !isUtc() ? inFull(v, type).replace(/ UTC$/, "") : inFull(v, type));
      const top = [when && [when.label || "When", full(when.value, "time")], who && [who.label || "Account", text(who.value)], folder && ["Folder", folder]].filter(Boolean), headline = text(head.value);
      return el("div", { className: "tk-panel" },
        why ? el("p", { className: "tk-why" }, el("i", { className: "tk-mark", ariaHidden: "true" }), why.includes(" ") ? why : "Worth a look") : "",
        el("h3", { className: head.type === "code" ? "tk-mono" : headline.length > 90 ? "tk-long" : "" }, ...marked(headline, q), what && what !== head ? el("small", {}, text(what.value)) : ""),
        top.length ? el("dl", { className: "tk-first" }, ...top.map(([label, words]) => el("div", {}, el("dt", {}, label), el("dd", {}, ...marked(words, q))))) : "",
        acts.length ? el("div", { className: "tk-acts" }, ...acts) : "",
        facts.length ? el("dl", { className: "tk-facts" }, ...facts.map((x) => {
          const words = full(x.value, x.type), rows = words.split("\n").filter(Boolean), said = saidOf(x, words, rows), long = words.length > 24 && x.type !== "time" && x.type !== "size" && !(rows.length > 1 && TIMES.test(rows[0]));
          return el("div", { className: words.length > 60 || rows.length > 1 ? "wide" : "" }, el("dt", {}, x.label, rows.length > 3 && !TIMES.test(rows[0]) ? el("small", {}, num(rows.length)) : ""), el("dd", {}, said, long ? copier(x.label, words) : ""));
        })) : "");
    }
    // One value, by what it is: a list of times, a list of files, a command, a path, or words.
    function saidOf(x, words, rows) {
      const q = state.q;
      if (rows.length && rows.every((r) => TIMES.test(r))) return el("span", { className: "tk-times-list" }, ...rows.map((r) => { const t = V.timeOf(r) / 1000; return el("span", {}, el("b", {}, dayOf(t)), " ", clockOf(t)); }));
      if (x.type !== "code" && (rows.length > 3 || (rows.length > 1 && rows.every((r) => /[\\/]/.test(r))))) {
        const all = el("ul"), rest = el("button", { type: "button", className: "link" }, `Show all ${num(rows.length)}`), line = (r) => el("li", { title: r }, ...(/[\\/]/.test(r) ? nameFirst(r, q) : marked(r, q)));
        all.append(...rows.slice(0, LISTED).map(line));
        rest.hidden = rows.length <= LISTED;
        rest.onclick = () => { const next = all.children.length; all.append(...rows.slice(next).map(line)); rest.hidden = true; all.children[next].tabIndex = -1; all.children[next].focus({ preventScroll: true }); };
        return el("div", { className: "tk-many" }, all, rest);
      }
      if (x.type === "code" || HASH.test(words)) return el("span", { className: "tk-mono" }, ...breaks(marked(words, q)));
      const [name, folder] = split(words);
      if (rows.length === 1 && folder && (x.type === "path" || /^(?:[A-Za-z]:\\|\\\\)[^\n]+$/.test(words))) return el("span", {}, el("span", { className: "tk-dir" }, ...marked(words.slice(0, folder.length + 1), q)), ...marked(name, q));
      return el("span", {}, ...marked(words, q));
    }
    function copier(label, words) {
      const b = el("button", { type: "button", className: "tk-copy", ariaLabel: "Copy " + label, title: "Copy" }, icon("copy"));
      b.onclick = async () => {
        try {
          await navigator.clipboard.writeText(words);
          b.replaceChildren(icon("tick"));
          b.ariaLabel = b.title = "Copied";
          setTimeout(() => { b.replaceChildren(icon("copy")); b.ariaLabel = "Copy " + label; b.title = "Copy"; }, 1600);
        } catch {
          const mark = document.createRange();
          mark.selectNodeContents(b.previousSibling);
          getSelection().removeAllRanges();
          getSelection().addRange(mark);
          say("The browser did not allow the copy. The value is marked: press Ctrl and C.");
        }
      };
      return b;
    }

    // ---------------------------------------------------------- a file as text

    let wrap = true;
    function textReader(words) {
      const lines = words.split(/\r\n|\n|\r/);
      if (lines.length > 1 && !lines[lines.length - 1]) lines.pop();
      const page = el("div", { className: "tk-text", tabIndex: 0, role: "region", ariaLabel: "The text of this file" }), rest = el("button", { type: "button", className: "tk-next" });
      const node = el("div", { className: "tk-reader" }, page, el("div", { className: "tk-foot" }, rest, el("span", { className: "small" }, counted(lines.length, "line"))));
      const place = el("span", { className: "small", role: "status" }), step = (by) => el("button", { type: "button", className: by < 0 ? "round" : "round tk-down", ariaLabel: by < 0 ? "Previous match" : "Next match", title: by < 0 ? "Previous match" : "Next match", onclick: () => me.step(by) }, icon("up"));
      const wrapper = el("input", { type: "checkbox", checked: wrap, onchange: () => { wrap = wrapper.checked; page.classList.toggle("tk-flat", !wrap); me.show(false); } });
      const prev = step(-1), next = step(1);
      let found = [], now = 0, q = "", drawn = 0, lit = new Set();
      page.style.setProperty("--tk-gutter", String(lines.length).length + "ch");
      page.classList.toggle("tk-flat", !wrap);
      const light = (i) => { page.children[i].replaceChildren(...marked(lines[i], q)); lit.add(i); };
      function draw(to) {
        const more = document.createDocumentFragment(), from = drawn;
        for (; drawn < Math.min(to, lines.length); drawn++) { const line = el("div", { className: "tk-line" }, lines[drawn]); line.dataset.n = drawn + 1; more.append(line); }
        page.append(more);
        if (q) for (const line of new Set(found.map((f) => f[0]))) if (line >= from && line < drawn) light(line);
        rest.hidden = drawn >= lines.length;
        rest.textContent = `Show ${num(Math.min(LINES, lines.length - drawn))} more lines`;
      }
      rest.onclick = () => draw(drawn + LINES);
      const me = { text: words, node,
        find(want) {
          for (const i of lit) page.children[i].replaceChildren(...(lines[i] ? [lines[i]] : []));
          lit = new Set();
          found = [];
          now = 0;
          q = want;
          const low = want.toLowerCase();
          if (low) for (let i = 0; i < lines.length && found.length < MOST_HITS; i++) {
            const line = lines[i].toLowerCase();
            if (line.length === lines[i].length) for (let k = line.indexOf(low), nth = 0; k >= 0 && found.length < MOST_HITS; k = line.indexOf(low, k + low.length)) found.push([i, nth++]);
          }
          for (const line of new Set(found.map((f) => f[0]))) if (line < drawn) light(line);
          hits.replaceChildren(place, prev, next, el("label", { className: "tk-wrap" }, wrapper, "Wrap long lines"));
          me.show(true);
        },
        step(by) { if (found.length) { now = (now + by + found.length) % found.length; me.show(true); } },
        // Bring the match someone is on into view.
        show(jumpTo) {
          prev.hidden = next.hidden = place.hidden = !q;
          prev.disabled = next.disabled = found.length < 2;
          place.textContent = !found.length ? "Not in this file" : `${num(now + 1)} of ${num(found.length)}${found.length === MOST_HITS ? " or more" : ""}`;
          page.querySelector("mark.now")?.classList.remove("now");
          if (!found.length) return;
          const [i, nth] = found[now];
          if (i >= drawn) draw(i + LINES);
          const mark = page.children[i].querySelectorAll("mark")[nth];
          if (!mark) return;
          mark.classList.add("now");
          if (!jumpTo) return;
          const box = page.getBoundingClientRect(), at = mark.getBoundingClientRect();
          if (at.top < box.top + 10 || at.bottom > box.bottom - 10) page.scrollTop += at.top - box.top - box.height / 2;
          if (at.left < box.left + 60 || at.right > box.right - 20) page.scrollLeft += at.left - box.left - box.width / 2;
        } };
      draw(LINES);
      return me;
    }

    // ---------------------------------------------------------- taking it away

    // Every row that matches now, with what its panel says, as a file a spreadsheet opens.
    async function saveList() {
      const s = state, v = view, name = (title.firstChild?.textContent || "list").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60), rows = [];
      let total = rowsIn(v);
      save.disabled = true;
      try {
        for (;;) {
          saveWords.textContent = rows.length ? `${num(rows.length)} of ${num(Math.min(total, MOST_SAVED))} rows` : "Saving";
          const got = await ask(rows.length, Math.min(SAVE_BY, MOST_SAVED - rows.length), s), more = (got && got.rows) || [];
          if (got) total = rowsIn(got);
          for (const row of more) rows.push(row);
          if (!more.length || rows.length >= Math.min(total, MOST_SAVED)) break;
        }
        const cols = v.columns || [], more = [...new Set(rows.flatMap((r) => (r.more || []).map((x) => x.label)))].filter((x) => !cols.some((c) => c.label === x));
        // With a great many different labels, what the panels say goes in one column.
        const apart = more.length <= 40, parts = ["\ufeff", csvLine([...cols.map((c) => c.label + (c.type === "time" ? " (UTC)" : c.type === "size" ? " (bytes)" : "")), ...(apart ? more : ["Everything else"])])];
        const plain = (value, type) => (nothing(value, type) ? "" : type === "time" ? stamp(value) : type === "size" || type === "number" ? (isNumber(value) ? Number(value) : text(value)) : text(value));
        for (const r of rows) {
          const said = new Map();
          for (const x of r.more || []) if (more.includes(x.label)) said.set(x.label, (said.has(x.label) ? said.get(x.label) + "\n" : "") + plain(x.value, x.type));
          parts.push(csvLine([...cols.map((c, k) => plain((r.cells || [])[k], c.type)), ...(apart ? more.map((x) => said.get(x) || "") : [[...said].map(([l, x]) => `${l}: ${x}`).join("\n")])]));
        }
        saveAs(new Blob(parts, { type: "text/csv" }), `trawl-${name || "list"}.csv`);
        say(total > rows.length ? `Saved the first ${num(rows.length)} of ${num(total)} rows, which is the most in one file. Search or filter for fewer.` : `Saved ${counted(rows.length, "row")}. Store the file as safely as the evidence.`);
      } catch (e) { if (e && e.message !== "Stopped") say(e.message); } finally { save.disabled = false; saveWords.textContent = "Save this list"; }
    }

    return { root, update, get source() { return ctx && ctx.source; } };
  }

  const pages = new WeakMap(); // the node of each page made -> the page
  let latest = null;
  function page(ctx) {
    const old = ctx.node ? pages.get(ctx.node) : latest && latest.root.isConnected && latest.source === ctx.source ? latest : null;
    const now = old || make();
    if (!old) pages.set(now.root, now);
    latest = now;
    return now.update(ctx);
  }
  return { page };
})();
