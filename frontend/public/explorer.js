"use strict";
// The file browser shared by the local page and docs/. Each page gives it a
// ``source``: functions named folders, files, map, cells and hot that answer as
// backend/listings.py does, plus tick(folder, on), tickAll(on) and ticked().
// File and folder names are untrusted: they only reach the page through textContent.
window.Explorer = (() => {
  const V = window.Visuals, { el, icon, num, size, sum, plural, NAMES } = V;
  const VIEWS = [["list", "List"], ["tiles", "Tiles"], ["bubbles", "Bubbles"], ["blocks", "Blocks"], ["dots", "Dots"], ["years", "Years"], ["types", "Types"]];
  const HINTS = {
    bubbles: "Each circle is a folder. Click one to go inside. Loose dots are files in this folder.",
    blocks: "Folders run left to right. A taller block holds more. Click one to open it.",
    years: "When files were last changed. Stronger colour means more files. Click a square to see them.",
    types: "What the names suggest is in this folder and below. Click a type to see its files.",
  };
  const DECISIONS = { personal_data: "Personal data likely", no_personal_data: "No personal data expected", needs_content_check: "Needs a content check" };
  const MATCHED = { name: "file name", folder: "folder name only", both: "file and folder name" };
  const PAGE = 200, BRANCH = 250;
  const NO_FILTERS = { q: "", severity: "", rule: "", category: "", form: "", year: "", evidence: "", filetype: "", opened: "", level: "", direct: false };
  // How sure a match is: 0 to 6 points, as backend/confidence.py adds them up.
  const MOST = 6, STRONG_FROM = 5, FAIR_FROM = 3, SURE = { 3: "Strong", 2: "Fair", 1: "Weak" };
  const sureLevel = (points) => points >= STRONG_FROM ? 3 : points >= FAIR_FROM ? 2 : 1;
  // The five answers behind the points, in words, by how many points each gave.
  const WHY = [
    ["The word is in a folder further up, not in the file\u2019s own name", "The word is in the name of the folder the file is in", "The word is in the file\u2019s own name"],
    ["One short word, which can mean other things", "One word, or a person\u2019s name", "A phrase, a code such as P45, or a number plate", "An ID number or an email address"],
    ["Not a type of file that records are usually kept in", "A document, spreadsheet, email or picture"],
    ["Nothing else about the name agrees", "Something else agrees: a second rule, or the name and a folder"],
    ["There are other words in the name too", "The name is nothing but that word"],
  ];
  // How much an Investigate finding matters: artefacts.RULES gives each rule a weight.
  const WEIGHTS = { 3: "Look at first", 2: "Worth a look", 1: "Collect" };
  // The five labels, in the words of the written guide.
  const LABELS = [
    [3, "The name matches a rule for the most sensitive records, such as payroll, health, identity documents or passwords."],
    [2, "The name matches a rule for records that usually name people, such as contact lists, staff files or contracts."],
    [1, "The name matches a rule for ordinary business records, which now and then name a person."],
    [0, "A document, spreadsheet or similar file with nothing in its name, or its folders, that points to personal data. It could still hold some."],
    [-1, "A program or system file. These do not hold personal records."],
  ];
  // The kinds of contents are contents.FORMS: the server and the worker hold the size bands.
  const FORM_KINDS = [["picture", "Photos and scans"], ["scanned", "Documents with scans or pictures"], ["text", "Text documents"], ["rows", "Large sheets"], ["sheet", "Small sheets"], ["slides", "Slides"], ["email", "Single emails"], ["mailbox", "Mailboxes"], ["bundle", "Zip bundles"], ["database", "Databases and backups"], ["sound", "Sound recordings"], ["video", "Videos"], ["contacts", "Contact lists"], ["icon", "Icons and thumbnails"]];
  // The groups are pii.FILE_KINDS: the server and the worker hold the extensions.
  const FILE_KINDS = [["documents", "Documents and slides"], ["spreadsheets", "Spreadsheets"], ["email", "Email and contacts"],
    ["images", "Pictures and scans"], ["archives", "Zip and archives"], ["databases", "Databases and backups"],
    ["media", "Audio and video"], ["other", "Everything else"]];

  // The tour is offered once. The answer is kept in this browser where it can
  // be: a page opened from disk may not be allowed to keep anything, and then
  // the offer comes back the next time the page is opened.
  const OFFERED = "trawl-tour-offered";
  let offered = false;
  const wasOffered = () => {
    if (offered) return true;
    try { return localStorage.getItem(OFFERED) === "1"; } catch { return false; }
  };
  const markOffered = () => {
    offered = true;
    try { localStorage.setItem(OFFERED, "1"); } catch { /* not kept */ }
  };

  // A time as it is written, with seconds, or the listing's own words where it is not a date we can read.
  const clock = (text) => { const ms = V.timeOf(text); return ms === null ? text : V.sayTime(ms) + (text.length >= 19 ? text.slice(16, 19) : ""); };

  // Every time a finding has: its own dates, and the date of each record that names it.
  const timesOf = (f) => [f.when, f.created, f.born, f.modified, f.accessed, ...(f.said || []).flatMap((x) => [x.t, x.first]), ...(f.ran ? f.ran.runs : []),
    ...(f.log ? [f.log.made, f.log.gone, ...f.log.events.map(([t]) => t)] : [])].map(V.timeOf).filter((t) => t !== null);
  // The chosen dates in milliseconds, whole days, up to the end of the last one. Null when none are chosen.
  const spanOf = (dates) => (dates ? [dates.from ? V.timeOf(dates.from) : -Infinity, dates.to ? V.timeOf(dates.to) + 864e5 : Infinity] : null);
  const inSpan = (span, t) => t !== null && t >= span[0] && t < span[1];
  // Where a finding goes between the chosen dates: at its own time, or else at the first of its records that is in
  // them. One with no date at all is kept, since nothing says it is from another time. Undefined leaves it out.
  function placeOf(f, times, span) {
    const own = V.timeOf(f.when), first = V.timeOf(f.first);
    if (!span || inSpan(span, own)) return own;
    const inside = times.filter((t) => inSpan(span, t));
    if (inside.length) return Math.min(...inside);
    if (inSpan(span, first)) return first;
    if (first !== null && own !== null && first < span[0] && own >= span[1]) return span[0]; // it went on all through them
    return own === null && !times.length ? null : undefined;
  }
  // How often each account started a program, by UserAssist, which counts them apart. The same profile can have
  // been collected twice, so an account's largest count is taken and not the sum.
  function runsBy(said) {
    const by = new Map();
    for (const x of said) if (x.learn === "userassist" && x.n) by.set(x.who, Math.max(by.get(x.who) || 0, x.n));
    return [...by].sort((a, b) => b[1] - a[1]);
  }
  // Every account that started it, the latest first, with how often and when, so no count is read as another's.
  function startedBy(said) {
    const by = new Map(), counts = new Map(runsBy(said));
    for (const x of said) {
      if (!x.who || /^S-1-/i.test(x.who) || !(x.learn === "userassist" || x.learn === "bam" || x.kind === "process")) continue;
      const a = by.get(x.who) || { t: "", from: new Set() };
      if (x.t > a.t) a.t = x.t;
      a.from.add(x.by);
      by.set(x.who, a);
    }
    const all = [...by].sort((a, b) => (a[1].t < b[1].t ? 1 : a[1].t > b[1].t ? -1 : 0)), from = [...new Set(all.flatMap(([, a]) => [...a.from]))];
    if (!all.length) return "";
    return `${from.join(" and ")}: ` + all.slice(0, 6).map(([who, a]) => { const n = counts.get(who), about = [n ? plural(n, "time") : "", a.t ? (n > 1 ? "last " : "") + clock(a.t) : ""].filter(Boolean).join(", "); return who + (about ? ` (${about})` : ""); }).join("; ") + (all.length > 6 ? `; and ${num(all.length - 6)} more` : "") + ".";
  }
  // Whether a download could be where a program came from: every word of one name is in the other, without the
  // words that installers share. "Advanced" alone does not make a port scanner's download an IP scanner's.
  const SHARED = /^(?:setup|install|installer|win|windows|amd|arm|bit|portable|full|latest|release|version|stable|beta|free|trial)$/;
  function alikeName(a, b) {
    const words = (name, apart) => (apart ? name.replace(/([a-z])([A-Z])/g, "$1 $2") : name).replace(/\.[a-z0-9]{1,4}$/i, "").toLowerCase().split(/[^a-z]+/).filter((w) => w.length > 1 && !SHARED.test(w));
    return [false, true].some((apart) => { const x = words(a, apart), y = words(b, apart); return x.length > 0 && x[0] === y[0] && (x.every((w) => y.includes(w)) || y.every((w) => x.includes(w))); });
  }

  function open(root, source, { left = [], right = [], say = () => {}, start = "", report = null, review = null, clear = null, resume = null, changed = null } = {}) {
    // ``review`` saves what was done by hand to a file, and puts it back from one: { save, load }, where there is one.
    // ``resume`` is a snapshot from before a refresh, and ``changed`` is told when there is a new one to keep.
    const past = resume && resume.v === 1 && Array.isArray(resume.stack) && resume.stack.length ? resume : null;
    const key = past ? past.key : "explorer" + Date.now() + Math.random();
    let stack = [], pos = -1, turn = 0, here = null, chosen = null, view = "list", by = "files", group = "severity";
    let sort = { by: "severity", desc: true }, reviewer = "", lastPicked = "";
    let ticking = 0, stop = null;
    const nodes = new Map(); // folder number -> its row in the tree
    const guard = (fn) => async (...a) => {
      try { say(""); return await fn(...a); } catch (e) { if (e.message !== "Stopped") say(e.message); }
    };

    // ------------------------------------------------------------- the frame

    const round = (name, label, fn) => el("button", { type: "button", className: "round", ariaLabel: label, title: label, onclick: fn }, icon(name));
    const back = round("back", "Back", () => history.back());
    const forward = round("forward", "Forward", () => history.forward());
    const up = round("up", "Up one folder", () => goUp());
    const address = el("nav", { className: "address", ariaLabel: "Where you are" });
    const search = el("input", { type: "search", spellcheck: false, autocomplete: "off", ariaLabel: "Search file and folder names" });
    const searchBox = el("form", { className: "search", role: "search", onsubmit: (e) => { e.preventDefault(); find({ ...NO_FILTERS, q: search.value.trim() }); } }, icon("search"), search);
    const views = el("div", { className: "views", role: "group", ariaLabel: "How to show this folder" });
    for (const [id, name] of VIEWS) {
      const b = el("button", { type: "button", onclick: () => { view = id; if (at().place !== "folder") go({ place: "folder", folder: at().folder }); else { paintViews(); guard(paintMain)(); } } }, icon(id), el("span", {}, name));
      b.dataset.view = id;
      views.append(b);
      if (id === "tiles") views.append(el("span", { className: "rule", ariaHidden: "true" }));
    }
    const options = el("div", { className: "options" });
    const banner = el("p", { className: "left-out", hidden: true }, el("span", {}, "Some folders are left out."), el("button", { type: "button", onclick: guard(async () => { await source.tickAll(true); await ticksChanged(); }) }, "Put them back"));
    // The confidence bar: the fewest points a match needs to be counted. The
    // columns are the ticked matches at each number of points, and the slider
    // under them is the bar. A match under it counts as no match everywhere.
    let sure = null;
    const barRange = el("input", { type: "range", min: 0, max: MOST, step: 1, value: 0, ariaLabel: "Fewest points a match needs to be counted" });
    const barCols = el("span", { className: "bar-cols", ariaHidden: "true" }), barSays = el("span", { className: "bar-says", role: "status" });
    const barRest = el("button", { type: "button", className: "link", title: "List the matches the bar leaves out", onclick: () => find({ level: "under" }, 0) });
    const barBox = el("div", { className: "bar-box", role: "group", ariaLabel: "Confidence bar", hidden: true },
      el("b", {}, "Confidence"), el("span", { className: "bar-slide" }, barCols, barRange), barSays, barRest);
    // ``to`` is where the slider is being dragged to, before it is let go.
    function paintBar(to = sure.bar) {
      const all = sum(sure.points), kept = sum(sure.points.slice(to)), most = Math.max(1, ...sure.points);
      barBox.hidden = false;
      barBox.classList.toggle("not-ready", !sure.ready);
      barRange.disabled = !sure.ready;
      barRange.value = to;
      barCols.replaceChildren(...sure.points.map((n, points) => {
        const col = el("i", { className: "s" + sureLevel(points) + (points < to ? " out" : "") });
        col.style.height = (n ? Math.max(14, Math.sqrt(n / most) * 100) : 5) + "%";
        return V.tip(col, `${points} of ${MOST} points`, SURE[sureLevel(points)] + " confidence", num(n) + (n === 1 ? " match" : " matches"), points < to ? "Left out" : "Counted");
      }));
      // The link keeps its room when it is not there, so the row does not jump as the bar moves.
      barRest.classList.toggle("gone", !sure.ready || !sure.bar || to !== sure.bar || kept === all);
      barRest.disabled = barRest.classList.contains("gone");
      barRest.textContent = `${num(all - kept)} left out`;
      barSays.textContent = !sure.ready ? sure.why : !to ? "Every match counts" : `${to}+ points \u00b7 ${num(kept)} of ${num(all)} count`;
      barRange.ariaValueText = !sure.ready ? sure.why : !to ? "Every match counts" : `${num(kept)} of ${num(all)} matches count: those with ${to} of ${MOST} points or more`;
      barRange.title = "Drag to the right to leave out the weakest matches";
    }
    const readBar = async () => { if (source.bar) { sure = await source.bar(); paintBar(); } };
    barRange.oninput = () => paintBar(Number(barRange.value));
    barRange.onchange = guard(async () => {
      try { sure = await source.bar(Number(barRange.value)); } finally { paintBar(); }
      await ticksChanged(true);
    });
    const quick = el("ul", { className: "quick" });
    const tree = el("ul", { className: "tree" });
    const treeTools = el("div", { className: "tree-tools" },
      el("button", { type: "button", onclick: () => { for (const n of nodes.values()) if (n.f.seq) shut(n); } }, "Close all"),
      el("button", { type: "button", onclick: guard(async () => { await source.tickAll(true); await ticksChanged(); }) }, "Tick all"),
      el("button", { type: "button", onclick: guard(async () => { await source.tickAll(false); await ticksChanged(); }) }, "Untick all"),
      source.onlyCopied ? el("button", { type: "button", onclick: guard(async () => { await source.onlyCopied(); await ticksChanged(); }) }, "Only folders with copied files") : "");
    const side = el("nav", { className: "side", ariaLabel: "Folders" }, quick, el("h2", {}, "Folders"), el("p", { className: "small" }, "Click a folder to open it. Untick it to leave it out."), treeTools, tree);
    const main = el("section", { className: "main", tabIndex: -1, ariaLabel: "Contents" });
    const details = el("aside", { className: "details", ariaLabel: "Details" });
    const status = el("footer", { className: "statusbar" });
    // Either side panel can be closed. In a small window the details start closed,
    // and picking a file opens them, unless they were closed by hand. On a phone
    // the folders cover the list instead of sitting beside it.
    const phone = matchMedia("(max-width:760px)"), small = matchMedia("(max-width:1400px)");
    const panes = { side: true, details: !small.matches };
    let byHand = false;
    const toggle = el("button", { type: "button", className: "pane-toggle", onclick: () => {
      if (phone.matches) app.classList.toggle("side-open");
      else panes.side = !panes.side;
      paintPanes();
    } }, icon("paneleft"), el("span", {}, "Folders"));
    const detailsToggle = el("button", { type: "button", className: "pane-toggle", onclick: () => { byHand = true; panes.details = !panes.details; paintPanes(); } }, icon("paneright"), el("span", {}, "Details"));
    function paintPanes() {
      app.classList.toggle("no-side", !panes.side);
      app.classList.toggle("no-details", !panes.details);
      for (const [button, open, what] of [[toggle, phone.matches ? app.classList.contains("side-open") : panes.side, "folders"], [detailsToggle, panes.details, "details"]]) {
        button.ariaExpanded = String(open);
        button.title = button.ariaLabel = (open ? "Hide the " : "Show the ") + what;
      }
    }
    small.addEventListener("change", () => { if (app.isConnected && !byHand) panes.details = !small.matches; paintPanes(); });
    phone.addEventListener("change", () => paintPanes());
    // Drag the edge of the folder pane to make it wider.
    const edge = el("div", { className: "edge", title: "Drag to resize", ariaHidden: "true" });
    edge.onpointerdown = (e) => { e.preventDefault(); edge.setPointerCapture(e.pointerId); };
    edge.onpointermove = (e) => { if (edge.hasPointerCapture(e.pointerId)) app.style.setProperty("--side-width", Math.max(230, Math.min(innerWidth * 0.55, e.clientX - app.querySelector(".panes").getBoundingClientRect().left)) + "px"); };
    // Triage is the file browser. Investigate is the same listing read for signs of an intrusion. Evidence, where
    // a version has it, is what else a collection held and what was read from it.
    const APART = new Set(["investigate", "evidence", "toolkit", "report"]), hasKit = !!(source.toolkit && window.Toolkit);
    const mode = (name, ...inside) => {
      const b = el("button", { type: "button", onclick: () => {
        if (name !== "triage") { if (at().place !== name) go({ place: name, folder: at().folder }); }
        else if (APART.has(at().place)) openFolder(at().folder);
      } }, ...inside);
      b.dataset.mode = name;
      return b;
    };
    const modes = source.findings ? el("div", { className: "choice mode" + (source.evidence ? " numbered" : ""), role: "group", ariaLabel: "What to do with this listing" },
      ...(source.evidence ? [mode("evidence", "Evidence")] : []), mode("triage", "Triage"), mode("investigate", icon("pulse"), "Investigate"), ...(hasKit ? [mode("toolkit", "Toolkit")] : []), ...(report ? [mode("report", "Report")] : [])) : "";
    const help = menu("Help", "help", [
      ["Take the tour", () => startTour(), "A click-through of each part of this page"],
      ["How it works", () => go({ place: "guide", folder: at().folder }), "What the labels mean and how to use them"],
      source.index ? ["What counts as High, Medium and Low", () => openIndex(), "Every section, and the words looked for in each country"] : null,
      clear ? ["Clear what Trawl keeps", clear, "See what is kept on this computer, and delete it"] : null]);
    const app = el("div", { className: "explorer" },
      el("header", { className: "titlebar" }, ...left, modes, el("span", { className: "gap" }), help, Look.picker(), ...right),
      el("div", { className: "toolbar" }, toggle, back, forward, up, address, searchBox, detailsToggle),
      el("div", { className: "commands" }, views, options, barBox, banner),
      el("div", { className: "panes" }, side, edge, main, details), status);
    root.replaceChildren(app);
    paintPanes();

    // ------------------------------------------------------------ moving about

    const at = () => stack[pos] || { place: "folder", folder: 0 };
    // Names stay in this tab's memory. The browser's own history only gets a number.
    function go(next, replace) {
      if (replace && pos >= 0) stack[pos] = next;
      else { if (pos >= 0) stack[pos].top = main.scrollTop; stack = stack.slice(0, pos + 1); stack.push(next); pos++; }
      history[replace || !pos ? "replaceState" : "pushState"]({ key, pos }, "");
      app.classList.remove("side-open");
      paintPanes();
      return guard(show)(true);
    }
    const openFolder = (seq) => go({ place: "folder", folder: seq });
    // From the main pane, go straight through folders that hold nothing but one folder.
    const enter = (seq) => go({ place: "folder", folder: seq, through: true });
    const find = (filters, folder = at().folder) => go({ place: "find", folder, filters: { ...NO_FILTERS, ...filters } });
    const goUp = () => {
      if (at().place !== "folder") return openFolder(at().folder);
      const trail = here.trail;
      if (trail.length > 1) openFolder(trail[trail.length - 2].seq);
    };
    const onPop = (e) => {
      if (!app.isConnected || !here) return;
      if (e.state?.home) return; // the page's own entry, underneath the listing's first one
      at().top = main.scrollTop;
      // An entry left by an earlier listing: make it ours, so Back and Forward keep working.
      if (e.state?.key !== key) return history.replaceState({ key, pos }, "");
      pos = Math.max(0, Math.min(e.state.pos, stack.length - 1)); // a refresh keeps only so many places ahead
      guard(show)(true);
    };
    addEventListener("popstate", onPop);

    // Where someone is and what they have chosen, for the page to keep. No names from the listing are in it, only
    // folder numbers, beside anything typed into a search. A file open in the Toolkit is kept as a number made from
    // its path, and a filter there only when its choices are not names.
    const KEPT = ["tool", "sort", "desc", "from", "to"], KEPT_FILTERS = ["what", "type", "place", "where", "src"];
    const plainly = (place) => {
      if (!place.tk) return place;
      const tk = Object.fromEntries(KEPT.filter((k) => place.tk[k] !== undefined).map((k) => [k, place.tk[k]]));
      const filters = Object.fromEntries(Object.entries(place.tk.filters || {}).filter(([k]) => KEPT_FILTERS.includes(k)));
      if (Object.keys(filters).length) tk.filters = filters;
      if (place.tk.path) tk.mark = V.markOf(place.tk.path);
      return { ...place, tk };
    };
    let chosenByHand = { ticks: [], checked: {}, relevant: {}, aside: {} }, noting = 0;
    function snapshot() {
      const from = Math.max(0, pos - 40);
      return { v: 1, key, base: from, pos: pos - from, stack: stack.slice(from, pos + 11).map(plainly), view, by, group, sort, bar: sure ? sure.bar : 0, ...chosenByHand,
        inv: { view: inv.view, zoom: inv.zoom, span: inv.span, series: inv.series, picked: inv.picked, from: [...inv.from], calm: inv.calm, relevant: inv.relevant, aside: inv.aside, dates: inv.dates, near: inv.near, q: inv.q } };
    }
    function note() {
      if (!changed) return;
      clearTimeout(noting);
      noting = setTimeout(() => { if (app.isConnected && pos >= 0) { at().top = main.scrollTop; changed(snapshot()); } }, 400);
    }
    const readChoices = async () => { if (changed && source.choices) { const { ticks, checked, relevant, aside } = await source.choices({}); chosenByHand = { ticks, checked, relevant, aside }; note(); } };
    main.addEventListener("scroll", note, { passive: true });
    // Put back what a snapshot holds. The browser's own entries from before a refresh are still there, so its
    // Back and Forward keep working when they carry this key.
    async function putBack() {
      if (Object.hasOwn(HINTS, past.view) || VIEWS.some(([id]) => id === past.view)) view = past.view;
      by = past.by || by; group = past.group || group; sort = past.sort || sort;
      Object.assign(inv, past.inv, { from: new Set((past.inv && past.inv.from) || []), kept: true });
      if (source.choices && ((past.ticks || []).length || ["checked", "relevant", "aside"].some((k) => Object.keys(past[k] || {}).length))) {
        const { ticks, checked, relevant, aside } = await source.choices({ ticks: past.ticks || [], checked: past.checked || {}, relevant: past.relevant || {}, aside: past.aside || {} });
        chosenByHand = { ticks, checked, relevant, aside };
      }
      if (past.bar && source.bar) sure = await source.bar(past.bar);
      const marks = past.stack.map((p) => p.tk && p.tk.mark).filter(Boolean);
      if (marks.length && source.named) {
        const paths = await source.named({ marks });
        for (const p of past.stack) if (p.tk && p.tk.mark) { const path = paths[p.tk.mark]; p.tk = { ...p.tk, ...(path ? { path } : {}) }; delete p.tk.mark; }
      }
      await plant();
      await readBar();
      const own = history.state?.key === key, there = own ? history.state.pos - (past.base || 0) : -1;
      if (own && past.stack[there]) { stack = [...new Array(past.base || 0).fill(past.stack[0]), ...past.stack]; pos = history.state.pos; }
      else { stack = [past.stack[past.pos] || past.stack[0]]; pos = 0; }
      history.replaceState({ key, pos }, "");
      await guard(show)(true);
      noteSigns();
    }

    async function show(moved) {
      const mine = ++turn, top = main.scrollTop;
      const timer = setTimeout(() => app.classList.add("busy"), 150);
      try {
        let next = await source.folders({ parent: at().folder });
        while (at().through && !next.folder.direct && next.folders.length === 1) next = await source.folders({ parent: next.folders[0].seq });
        if (mine !== turn) return;
        at().folder = next.folder.seq;
        here = next;
        chosen = null;
        paintBars();
        await reveal(here.trail, moved && at().place === "folder");
        if (mine !== turn) return;
        paintDetails();
        await repaint();
        if (mine === turn) { main.scrollTop = moved ? at().top || 0 : top; note(); }
      } finally {
        clearTimeout(timer);
        if (mine === turn) app.classList.remove("busy");
      }
    }

    // Draw the main pane again without losing the keyboard's place on the page.
    async function repaint(then) {
      const inside = app.contains(document.activeElement);
      await paintMain();
      if (inside && !app.contains(document.activeElement)) (then && main.querySelector(then) || main).focus({ preventScroll: true });
    }
    function paintBars() {
      const place = at().place, f = here.folder, name = f.path ? f.name : "All files";
      back.disabled = pos <= 0;
      forward.disabled = pos >= stack.length - 1;
      up.disabled = place === "folder" && here.trail.length < 2;
      const parts = here.trail.map((t, i) => {
        const last = i === here.trail.length - 1 && place === "folder";
        const b = el("button", { type: "button", onclick: () => openFolder(t.seq) }, i ? "" : icon("drive"), i ? t.name : "All files");
        if (last) b.setAttribute("aria-current", "page");
        return el("span", {}, i ? icon("chevron") : "", b);
      });
      if (place !== "folder") parts.push(el("span", {}, icon("chevron"), el("b", {}, { find: "Search results", hot: "Folders to check first", log: "Review log", guide: "How it works", index: "High, Medium and Low", investigate: "Investigate", evidence: "Evidence", toolkit: "Toolkit", report: "Report" }[place])));
      address.replaceChildren(...parts);
      address.scrollLeft = address.scrollWidth;
      search.placeholder = "Search in " + name;
      search.value = place === "find" ? at().filters.q : "";
      paintViews();
      banner.hidden = !source.ticked();
      const quickItem = (label, picture, on, fn, figure) => {
        const b = el("button", { type: "button", onclick: fn }, picture, el("span", {}, label), figure === undefined ? "" : el("b", {}, num(figure)));
        if (on) b.setAttribute("aria-current", "page");
        return el("li", {}, b);
      };
      const root = nodes.get(0)?.f, all = !root ? [] : root.state === "off" ? [0, 0] : root.counts, only = place === "find" && !at().folder && at().filters;
      const dot = (s) => el("i", { className: "dot " + V.colour(s) });
      quick.replaceChildren(
        quickItem("High sensitivity files", dot(3), only && only.severity === 3, () => find({ severity: 3 }, 0), all[0]),
        quickItem("Medium sensitivity files", dot(2), only && only.severity === 2, () => find({ severity: 2 }, 0), all[1]),
        quickItem("Folders to check first", icon("flag"), place === "hot", () => go({ place: "hot", folder: 0, severity: 3 })),
        ...(signs === null ? [] : [quickItem("Signs to investigate", icon("pulse"), false, () => go({ place: "investigate", folder: 0 }), signs)]),
        ...(source.log ? [quickItem("Review log", icon("clock"), place === "log", () => go({ place: "log", folder: 0 }))] : []));
      const total = sum(f.counts);
      status.replaceChildren(el("span", {}, `${plural(here.folders.length, "folder")} and ${plural(f.direct, "file")} here. ${num(total)} with everything below.`), V.legend(f.counts, f.state === "off" ? null : (o) => find(o)));
    }
    function paintViews() {
      for (const b of views.querySelectorAll("button")) b.ariaPressed = String(at().place === "folder" && b.dataset.view === view);
      const now = at().place, apart = APART.has(now);
      app.classList.toggle("investigating", apart);
      if (modes) for (const b of modes.children) b.ariaPressed = String(b.dataset.mode === (apart ? now : "triage"));
    }

    // --------------------------------------------------------------- the tree

    // A folder in the tree. Clicking the name opens it here and in the main pane.
    function treeNode(f) {
      const n = { f, kids: el("ul", { hidden: true }), loaded: 0, all: null };
      n.twist = el("button", { type: "button", className: "twist", tabIndex: -1 }, icon("chevron"));
      n.twist.onclick = guard(() => n.kids.hidden ? unfold(n) : shut(n));
      n.box = el("input", { type: "checkbox" });
      n.box.onchange = guard(async () => { const on = n.box.checked; await source.tick(n.f, on); await ticksChanged(); });
      n.art = el("span", { className: "art" });
      n.count = el("span", { className: "count" });
      n.name = el("button", { type: "button", className: "folder-name" }, n.art, el("span", {}, f.path ? f.name : "All files"), n.count);
      n.name.onclick = guard(async () => {
        if (at().place !== "folder" || at().folder !== f.seq) return openFolder(f.seq);
        if (n.kids.hidden) await unfold(n);
        else if (f.seq) shut(n);
      });
      n.name.onkeydown = guard(async (e) => {
        if (e.key === "ArrowRight" && n.kids.hidden) await unfold(n);
        else if (e.key === "ArrowLeft") { if (n.kids.hidden) n.item.parentNode.closest("li")?.querySelector(".folder-name")?.focus(); else shut(n); }
        else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          const shown = [...tree.querySelectorAll(".folder-name")].filter((b) => b.offsetParent);
          shown[shown.indexOf(n.name) + (e.key === "ArrowDown" ? 1 : -1)]?.focus();
        } else return;
        e.preventDefault();
      });
      n.row = el("div", { className: "row" }, n.twist, n.box, n.name);
      n.name.tabIndex = n.box.tabIndex = -1;
      n.row.addEventListener("focusin", () => tabStop(n));
      n.item = el("li", {}, n.row, n.kids);
      nodes.set(f.seq, n);
      paintNode(n);
      return n;
    }
    // Tab goes to one folder in the tree. The arrow keys move between folders.
    function tabStop(n) {
      if (stop) stop.name.tabIndex = stop.box.tabIndex = -1;
      stop = n;
      n.name.tabIndex = n.box.tabIndex = 0;
    }
    function paintNode(n) {
      const f = n.f, label = f.path ? f.name : "All files", open = !n.kids.hidden;
      n.twist.classList.toggle("none", !f.folders);
      n.twist.disabled = !f.folders;
      n.twist.ariaLabel = (open ? "Close " : "Open ") + label;
      n.name.ariaExpanded = f.folders ? String(open) : null;
      n.row.classList.toggle("open", open);
      n.row.classList.toggle("off", f.state === "off");
      n.box.checked = f.state !== "off";
      n.box.indeterminate = f.state === "mixed";
      n.box.ariaLabel = "Include " + label;
      n.art.replaceChildren(f.path ? V.folderArt(f.counts) : icon("drive"));
      n.count.textContent = f.counts[0] ? num(f.counts[0]) : "";
      if (f.counts[0]) V.tip(n.count, plural(f.counts[0], "file") + " look highly sensitive", "in this folder and below");
    }
    async function unfold(n) {
      if (!n.f.folders) return;
      if (!n.all) { n.all = (await source.folders({ parent: n.f.seq })).folders; await more(n); }
      n.kids.hidden = false;
      paintNode(n);
      // A folder with a single folder in it: open that too.
      if (n.all.length === 1 && !n.f.direct) await unfold(nodes.get(n.all[0].seq));
    }
    function shut(n) { if (n.kids.contains(stop?.row)) tabStop(n); n.kids.hidden = true; paintNode(n); }
    function more(n, least = 0) {
      n.kids.querySelector(":scope > .more")?.remove();
      const next = n.all.slice(n.loaded, Math.max(n.loaded + BRANCH, least));
      n.kids.append(...next.map((f) => treeNode(f).item));
      n.loaded += next.length;
      const rest = n.all.length - n.loaded;
      if (rest) n.kids.append(el("li", { className: "more" }, el("button", { type: "button", onclick: () => more(n) }, `Show ${num(Math.min(rest, BRANCH))} more folders`)));
    }
    // Open the tree down to the folder on show and mark it.
    async function reveal(trail, inside) {
      for (let i = 0; i < trail.length - 1; i++) {
        const n = nodes.get(trail[i].seq);
        if (!n) return;
        if (n.kids.hidden) await unfold(n);
        const place = n.all.findIndex((f) => f.seq === trail[i + 1].seq);
        if (place >= n.loaded) more(n, place + 1);
      }
      tree.querySelector(".row.on")?.classList.remove("on");
      const n = nodes.get(trail[trail.length - 1].seq);
      if (!n) return;
      if (inside && n.kids.hidden) await unfold(n);
      n.row.classList.add("on");
      tabStop(n);
      const box = n.row.getBoundingClientRect(), pane = side.getBoundingClientRect();
      if (box.top < pane.top + 40 || box.bottom > pane.bottom - 20) side.scrollTop += box.top - pane.top - pane.height / 3;
    }
    // Read the totals of every folder on show again: the ticks have changed, or
    // the confidence bar has moved. The ticks change what the bar counts too.
    async function ticksChanged(barMoved) {
      const mine = ++ticking, seqs = [...nodes.keys()];
      for (let i = 0; i < seqs.length; i += 500) {
        const { folders } = await source.folders({ show: seqs.slice(i, i + 500) });
        if (mine !== ticking) return; // a later tick is on its way
        for (const f of folders) { const n = nodes.get(f.seq); if (n) { n.f = f; paintNode(n); } }
      }
      for (const n of nodes.values()) if (n.all) n.all = n.all.map((f) => nodes.get(f.seq)?.f || f);
      if (!barMoved) await readBar();
      await readChoices();
      await show();
    }

    // ----------------------------------------------------------- the main pane

    async function paintMain() {
      closeAbout();
      if (!here) return;
      const mine = turn, now = at();
      options.replaceChildren();
      if (now.place === "find") return results(mine);
      if (now.place === "hot") return hot(mine);
      if (now.place === "log") return log(mine);
      if (now.place === "guide") return guide();
      if (now.place === "index") return labelIndex(mine);
      if (now.place === "investigate") return investigate(mine);
      if (now.place === "evidence") return evidencePage(mine);
      if (now.place === "toolkit" && hasKit) return toolkitPage();
      if (now.place === "report" && report) return reportPage(mine);
      const box = el("div", { className: "view " + view }), parts = [box], f = here.folder;
      if (f.state === "off") parts.unshift(el("p", { className: "notice" }, "This folder is left out of the totals. ", el("button", { type: "button", onclick: guard(async () => { await source.tick(f, true); await ticksChanged(); }) }, "Put it back")));
      if (view === "list" || view === "tiles") {
        main.replaceChildren(...parts);
        return listing(box, mine);
      }
      const asked = view;
      const pick = (o) => find(o);
      if (view === "bubbles" || view === "blocks") {
        options.append(V.choice("Size by", [["files", "By number of files"], ["bytes", "By size"]], by, (k) => { by = k; guard(paintMain)(); }));
        const data = await source.map({ folder: now.folder, by });
        if (mine !== turn || asked !== view) return;
        main.replaceChildren(...parts);
        if (!sum(data.node[by])) return box.append(el("p", { className: "empty" }, "Nothing to draw here."));
        const draw = () => V[view](box, data, by, { open: enter, pick });
        parts.unshift(el("p", { className: "hint" }, HINTS[view]));
        main.replaceChildren(...parts);
        draw();
        return V.resized(box, () => { if (box.isConnected && asked === view) draw(); });
      }
      const { cells } = await source.cells({ folder: now.folder });
      if (mine !== turn || asked !== view) return;
      const hint = el("p", { className: "hint" }, HINTS[view] || "");
      parts.unshift(hint);
      main.replaceChildren(...parts);
      if (!cells.length) return box.append(el("p", { className: "empty" }, "No files to show."));
      if (view === "dots") {
        const chart = V.dots(box, cells, pick, group);
        hint.textContent = chart.each > 1 ? `Each dot stands for about ${num(chart.each)} files. Click one to see files like it.` : "Each dot is one file. Click one to see files like it.";
        options.append(V.choice("Group the dots by", [["severity", "Sensitivity"], ["rule", "Type of data"], ["year", "Year"]], group, (k) => { group = k; chart.group(k); }));
      } else if (view === "years") V.yearGrid(box, cells, pick);
      else V.typeTable(box, cells, pick);
    }

    // One folder's own folders and files, like any file browser.
    async function listing(box, mine) {
      const f = here.folder, tiles = view === "tiles";
      const way = sort.desc ? -1 : 1, compare = { severity: (a, b) => a.counts[0] - b.counts[0] || a.counts[1] - b.counts[1] || a.counts[2] - b.counts[2], size: (a, b) => a.bytes - b.bytes }[sort.by];
      const folders = compare ? [...here.folders].sort((a, b) => way * compare(a, b)) : sort.desc ? [...here.folders].reverse() : here.folders;
      const place = tiles ? box : el("tbody");
      if (!tiles) box.append(el("table", { className: "files" }, el("thead", {}, el("tr", {}, ...headings())), place));
      if (tiles) options.append(sorter());
      const most = Math.max(1, ...folders.map((x) => sum(x.counts)));
      const query = { folder: f.seq, direct: true, sort: sort.by, desc: sort.desc };
      await fill(place, mine, folders, (x) => tiles ? folderTile(x) : folderRow(x, most), query, (x) => tiles ? fileTile(x) : fileRow(x), tiles ? 0 : 4);
      if (mine === turn && !place.childElementCount) box.replaceChildren(el("p", { className: "empty" }, "This folder is empty."));
    }
    // Add rows a page at a time, and the next page when the end comes into view.
    async function fill(place, mine, folders, folderItem, query, fileItem, columns) {
      let shown = 0, offset = 0, rest = true, busy = false;
      const button = el("button", { type: "button" }, "Show more");
      const last = columns ? el("tr", { className: "more" }, el("td", {}, button)) : el("div", { className: "more" }, button);
      async function next() {
        if (busy) return;
        busy = true;
        try {
          last.remove();
          if (shown < folders.length) {
            place.append(...folders.slice(shown, shown + PAGE).map(folderItem));
            shown = Math.min(folders.length, shown + PAGE);
          }
          if (shown >= folders.length && rest) {
            const data = await source.files({ ...NO_FILTERS, ...query, offset, limit: PAGE });
            if (mine !== turn) return;
            place.append(...data.files.map(fileItem));
            fitPaths(".path-line:empty");
            offset += data.files.length;
            rest = data.has_more;
          }
          if (shown < folders.length || rest) { place.append(last); watch.observe(last); }
        } catch (e) {
          if (mine === turn) place.append(last); // so it can be tried again
          throw e;
        } finally { busy = false; }
      }
      const watch = new IntersectionObserver((seen) => { if (seen.some((s) => s.isIntersecting) && last.isConnected) { watch.unobserve(last); guard(next)(); } }, { root: main, rootMargin: "300px" });
      button.onclick = guard(next);
      await next();
      return () => offset;
    }

    function heading(label, by, desc, cls = "") {
      const on = sort.by === by, th = el("th", { scope: "col", className: cls });
      if (on) th.setAttribute("aria-sort", sort.desc ? "descending" : "ascending");
      th.append(el("button", { type: "button", onclick: () => { sort = { by, desc: on ? !sort.desc : desc }; guard(repaint)("th[aria-sort] button"); } }, label, el("i", { className: "arrow", ariaHidden: "true" }, on ? sort.desc ? "\u25BC" : "\u25B2" : "")));
      return th;
    }
    const headings = () => [heading("Name", "name", false), heading("Sensitivity", "severity", true, "sens"), heading("Size", "size", true, "n"),
      // A list of files by when they were last opened shows that date in place of the last change.
      at().opened ? el("th", { scope: "col", className: "late" }, "Last opened") : heading("Modified", "modified", true, "late")];
    function sorter() {
      const pick = el("select", { onchange: () => { sort = { by: pick.value, desc: pick.value !== "name" }; guard(paintMain)(); } },
        ...[["severity", "Most sensitive first"], ["name", "Name"], ["size", "Largest first"], ["modified", "Newest first"]].map(([v, t]) => el("option", { value: v }, t)));
      pick.value = sort.by;
      return el("label", { className: "inline" }, "Sort ", pick);
    }
    const pill = (s) => el("span", { className: "pill" }, el("i", { className: "dot " + V.colour(s) }), NAMES[s]);
    // Three small bars, like a signal: how sure a match is. Nothing for a file with no confidence.
    const hasPoints = (points) => points !== null && points !== undefined;
    const meter = (points) => !hasPoints(points) ? "" : el("i", { className: "sure s" + sureLevel(points), role: "img", ariaLabel: SURE[sureLevel(points)] + " confidence",
      title: `${SURE[sureLevel(points)]} confidence, ${points} of ${MOST} points` }, el("i"), el("i"), el("i"));
    const verdict = (r) => r ? el("span", { className: "verdict" }, icon("tick"), DECISIONS[r.decision]) : "";
    // A folder's whole path, on up to two lines. If it is longer than that, folders
    // come out of the middle: the first one and those nearest the file stay, and
    // the whole path is in the tooltip. What fits depends on the width, so it is
    // worked out once the element is on the page and again when the width changes.
    const whole = new WeakMap(), ruler = document.createElement("canvas").getContext("2d"), widths = new Map();
    let rulerFont = "", fitted = 0;
    const pathLine = (path, tag = "small") => { const node = el(tag, { className: "path-line" }); whole.set(node, path); return node; };
    function linesFor(text, room) {
      let lines = 1, used = 0;
      for (const piece of text.split(/(?<=[\\ ])/)) { // where the browser can break it
        if (!widths.has(piece)) widths.set(piece, ruler.measureText(piece).width);
        const wide = widths.get(piece);
        if (used && used + wide > room) { lines++; used = 0; }
        used += wide;
        while (used > room) { lines++; used -= room; }
      }
      return lines;
    }
    function shorten(path, room) {
      const parts = path.split("\\");
      if (parts.length < 3 || linesFor(path, room) <= 2) return path;
      for (let from = 2; from < parts.length; from++) {
        const text = [parts[0], "\u2026", ...parts.slice(from)].join("\\");
        if (linesFor(text, room) <= 2) return text;
      }
      return "\u2026\\" + parts[parts.length - 1];
    }
    function fitPaths(which = ".path-line") {
      const nodes = [...main.querySelectorAll(which)];
      if (!nodes.length) return;
      const room = nodes[0].clientWidth - 1, font = getComputedStyle(nodes[0]).font; // the same for every row of a view
      if (rulerFont !== font || widths.size > 50000) { ruler.font = rulerFont = font; widths.clear(); }
      for (const node of nodes) {
        const path = whole.get(node), text = room > 0 ? shorten(path, room) : path;
        node.replaceChildren(...(text || "(top level)").split(/(?<=\\)/).flatMap((part, i) => i ? [el("wbr"), part] : [part]));
        node.title = text === path ? "" : path;
      }
    }
    new ResizeObserver(() => { if (main.clientWidth !== fitted) { fitted = main.clientWidth; requestAnimationFrame(() => fitPaths()); } }).observe(main);
    const day = (d) => (d || "").replace("T", " ").slice(0, 16);

    // Click a name to open it. Click elsewhere on the row for details, double click to open.
    function selectable(node, thing, enter) {
      node.addEventListener("click", (e) => { if (e.detail < 2) choose(node, thing); });
      if (enter) node.addEventListener("dblclick", () => { if (node.isConnected) enter(); });
      return node;
    }
    function choose(node, thing) {
      main.querySelector(".chosen")?.classList.remove("chosen");
      node.classList.add("chosen");
      chosen = thing;
      paintDetails();
      if (thing.file && !panes.details && !byHand) {
        panes.details = true;
        paintPanes();
        node.scrollIntoView({ block: "nearest" });
      }
    }
    const enterFolder = (f) => (e) => { e.stopPropagation(); if (e.detail < 2) enter(f.seq); };
    function folderRow(f, most) {
      const row = el("tr", { className: "is-folder" + (f.state === "off" ? " off" : "") },
        el("td", {}, el("div", { className: "cell" }, V.folderArt(f.counts), el("span", {}, el("button", { type: "button", className: "name", onclick: enterFolder(f) }, f.name), f.review ? verdict(f.review) : ""))),
        el("td", {}, V.bar(f.counts, Math.sqrt(sum(f.counts) / most)), el("small", {}, f.state === "off" ? el("b", {}, "Left out. ") : "", f.counts[0] ? el("b", {}, num(f.counts[0]) + " high") : "", f.counts[0] && f.counts[1] ? ", " : "", f.counts[1] ? num(f.counts[1]) + " medium" : "")),
        el("td", { className: "n" }, size(f.bytes), el("small", {}, plural(sum(f.counts), "file"))),
        el("td", { className: "late go-in" }, el("button", { type: "button", className: "enter", tabIndex: -1, onclick: enterFolder(f) }, "Open", icon("chevron"))));
      return selectable(row, { folder: f }, () => enter(f.seq));
    }
    const signOf = (f) => flagged.get(((f.folder ? f.folder + "\\" : "") + f.name).toLowerCase());
    function fileRow(f, withFolder) {
      const sign = signOf(f);
      return selectable(el("tr", { className: "is-file" + (!withFolder && here.folder.state === "off" ? " off" : "") },
        el("td", {}, el("div", { className: "cell" }, V.fileArt(f.name, f.severity), el("span", {}, el("button", { type: "button", className: "name" }, f.name),
          sign ? el("small", { className: "sign" }, icon("pulse"), sign.rule.title) : "", withFolder ? pathLine(f.folder) : ""))),
        el("td", {}, pill(f.severity), f.below ? el("small", { className: "below-bar" }, meter(f.confidence), "Left out: " + f.below.rule) : el("small", {}, f.rule ? meter(f.confidence) : "", f.rule || "")),
        el("td", { className: "n" }, size(f.size)), el("td", { className: "late" }, day(at().opened ? f.accessed : f.modified).split(" ")[0])), { file: f });
    }
    function folderTile(f) {
      const b = el("button", { type: "button", className: "tile" + (f.state === "off" ? " off" : ""), onclick: enterFolder(f) }, V.folderArt(f.counts), el("span", { className: "tile-name" }, f.name),
        el("small", {}, f.state === "off" ? "Left out" : f.counts[0] ? el("b", {}, num(f.counts[0]) + " high") : num(sum(f.counts)) + " files"), V.bar(f.counts));
      return V.tip(b, f.name, plural(sum(f.counts), "file") + ", " + size(f.bytes), "Click to open");
    }
    function fileTile(f) {
      const b = el("button", { type: "button", className: "tile" }, V.fileArt(f.name, f.severity), el("span", { className: "tile-name" }, f.name), el("small", {}, f.rule || NAMES[f.severity]));
      b.onclick = () => choose(b, { file: f });
      return b;
    }

    // Files from this folder and below, with filters.
    async function results(mine) {
      const now = at(), f = now.filters, { cells, likely = [], forms = [] } = await source.cells({ folder: now.folder });
      if (mine !== turn) return;
      const groups = [...new Set([...likely.map((c) => c[0]), f.category].filter(Boolean))].sort();
      const formName = (FORM_KINDS.find(([k]) => k === f.form) || ["", ""])[1];
      const change = (o) => go({ ...now, filters: { ...f, ...o } }, true);
      const pick = (label, name, list) => {
        const s = el("select", { name, onchange: () => { lastPicked = name; change({ [name]: name === "severity" && s.value !== "" ? Number(s.value) : s.value }); } }, el("option", { value: "" }, "Any"), ...list.map(([v, t]) => el("option", { value: v }, t)));
        s.value = String(f[name]);
        return el("label", { className: f[name] === "" ? "" : "set" }, label, s);
      };
      const rules = [...new Set(cells.filter((c) => c[2]).map((c) => c[2]))].sort(), years = [...new Set(cells.map((c) => c[0]))].filter(Boolean).sort().reverse();
      const place = el("tbody"), where = here.folder.path ? here.folder.name : "all files", total = el("span", { role: "status" });
      // A group's files are counted with its likelihood. The cells do not carry the group.
      const span = f.opened.split("..").map((d) => V.sayTime(V.timeOf(d), false)), opened = f.opened && "last opened " + (span[0] === span[1] ? "on " + span[0] : span.join(" to "));
      const known = f.q || f.evidence || f.filetype || f.direct || f.opened || f.level ? null
        : f.form ? (f.category && !f.rule && !f.year ? sum(forms.filter((c) => c[0] === f.form && c[2] === f.category && (f.severity === "" || c[6] === f.severity)).map((c) => c[4])) : null)
        : f.category ? (f.severity === "" && !f.rule && !f.year ? (likely.find((c) => c[0] === f.category) || [0, 0, 0])[2] : null)
        : sum(cells.filter((c) => (f.severity === "" || c[1] === f.severity) && (!f.rule || c[2] === f.rule) && (!f.year || (f.year === "none" ? V.noDate(c[0]) : c[0] === f.year))).map((c) => c[3]));
      const names = [f.severity === "" ? "" : NAMES[f.severity] + " sensitivity", f.category, f.rule, formName.toLowerCase(), f.year && (f.year === "none" ? "no date" : "last changed in " + f.year), f.filetype && (FILE_KINDS.find(([k]) => k === f.filetype) || ["", ""])[1].toLowerCase(), opened,
        f.level && (f.level === "under" ? "left out by the confidence bar" : SURE[f.level].toLowerCase() + " confidence"), f.q && "\u201C" + f.q + "\u201D"].filter(Boolean).join(", ");
      main.replaceChildren(
        el("div", { className: "results-top" }, el("h2", {}, names ? names[0].toUpperCase() + names.slice(1) : "All files"), total, el("button", { type: "button", onclick: () => openFolder(now.folder) }, icon("close"), "Close results")),
        el("p", { className: "small" }, f.direct ? "Directly in " : "In ", el("b", {}, where), f.direct ? ". " : " and everything below. ",
          now.folder ? el("button", { type: "button", className: "link", onclick: () => go({ ...now, folder: 0, filters: { ...f, direct: false } }) }, "Look in all files") : ""),
        el("div", { className: "filters" }, pick("Sensitivity", "severity", V.LEVELS.map((s) => [s, NAMES[s]])), pick("Group", "category", groups.map((x) => [x, x])), pick("Type of data", "rule", rules.map((x) => [x, x])), pick("Last changed", "year", [...years.map((y) => [y, y]), ["none", "No date"]]),
          pick("File type", "filetype", FILE_KINDS), pick("Likely contents", "form", FORM_KINDS), pick("Matched on", "evidence", [["name", "File name"], ["folder", "Folder name only"]]),
          sure?.ready ? pick("Confidence", "level", [["3", "Strong"], ["2", "Fair"], ["1", "Weak"], ...(sure.bar || f.level === "under" ? [["under", "Left out by the bar"]] : [])]) : "",
          f.opened ? el("button", { type: "button", className: "chip", title: "Stop filtering by when files were last opened", onclick: () => change({ opened: "" }) }, opened[0].toUpperCase() + opened.slice(1), icon("close")) : ""),
        f.opened ? el("p", { className: "small" }, "Last opened is the latest time only, and Windows does not always keep it up to date. Virus scans and backups move it too.") : "",
        f.level === "under" ? el("p", { className: "small" }, "These names matched a rule, but with fewer points than the confidence bar asks for, so they count as no match. Move the bar down to count them again.") : "",
        el("table", { className: "files found" }, el("thead", {}, el("tr", {}, ...headings())), place));
      main.querySelector(`select[name="${lastPicked}"]`)?.focus();
      lastPicked = "";
      const got = await fill(place, mine, [], null, { ...f, folder: now.folder, sort: sort.by, desc: sort.desc }, (x) => fileRow(x, true), 4);
      if (mine !== turn) return;
      total.textContent = known !== null ? plural(known, "file") : place.querySelector(".more") ? "First " + num(got()) + " shown. Scroll for more." : plural(got(), "file");
      if (!got()) place.append(el("tr", {}, el("td", { colSpan: 4, className: "empty" }, "No files match.")));
    }

    async function hot(mine) {
      const now = at(), { folders } = await source.hot({ folder: 0, severity: now.severity });
      if (mine !== turn) return;
      options.append(V.choice("Sensitivity", [[3, "High"], [2, "Medium"], [1, "Low"], [0, "No match"]], now.severity, (k) => go({ ...now, severity: k }, true)));
      const most = Math.max(1, ...folders.map((f) => f.files));
      main.replaceChildren(el("div", { className: "results-top" }, el("h2", {}, "Folders to check first")), el("p", { className: "small" }, "Folders with the most of these files directly inside them."),
        folders.length ? el("ol", { className: "ranks" }, ...folders.map((f) => {
          const cut = f.path.lastIndexOf("\\"), fill = el("i", { className: "fill " + V.colour(now.severity) });
          fill.style.width = f.files / most * 100 + "%";
          return el("li", {}, el("button", { type: "button", onclick: () => openFolder(f.seq) }, V.folderArt(V.LEVELS.map((s) => s === now.severity ? 1 : 0)),
            el("span", { className: "rank-name" }, el("b", {}, f.path.slice(cut + 1) || "All files"), cut > 0 ? pathLine(f.path.slice(0, cut)) : "", el("small", {}, f.rules.join(" \u00b7 ")), verdict(f.review)),
            el("span", { className: "rank-bar" }, el("b", {}, num(f.files)), el("span", { className: "track" }, fill))));
        })) : el("p", { className: "empty" }, "No folders to show."));
      fitPaths();
    }

    async function log(mine) {
      const { reviews } = await source.log();
      if (mine !== turn) return;
      main.replaceChildren(el("div", { className: "results-top" }, el("h2", {}, "Review log")), reviews.length
        ? el("table", { className: "files log" }, el("thead", {}, el("tr", {}, ...["Folder", "Decision", "Note", "Reviewer", "Time (UTC)"].map((t) => el("th", { scope: "col" }, t)))),
          el("tbody", {}, ...reviews.map((r) => el("tr", {}, el("td", {}, r.path ? pathLine(r.path, "span") : "All files"), el("td", {}, DECISIONS[r.decision] || "Cleared"), el("td", {}, r.note), el("td", {}, r.reviewer), el("td", {}, r.reviewed_at.replace("T", " ").slice(0, 16))))))
        : el("p", { className: "empty" }, "No folders have been reviewed yet. Open a folder and use the Details panel."));
      fitPaths();
    }

    // The written guide.
    function guide() {
      const steps = [
        ["Start with the worst.", "High sensitivity files, top left, lists every one. Folders to check first ranks the folders that hold the most."],
        ["Open a folder.", "The Details panel shows how much of it looks sensitive, the types found, and how likely each type is to be there. The Folders and Details buttons at the top close and open the side panels."],
        ["Click anything that counts files.", "A colour in a bar, a type, a likelihood row or a label in the bottom bar opens the list of files behind it."],
        ["Narrow the list.", "Search by name, then filter by sensitivity, group, type of data, date and file type."],
        ["Leave out what does not matter.", "Untick a folder and it drops out of the totals, the charts and the downloads."],
        source.bar ? ["Raise the bar on weak matches.", "Confidence, above the list, is how sure a match has to be before it counts. Slide it to the right and the weakest matches count as no match in every total, chart and download. The columns show how many matches there are at each number of points, and the link beside them lists what has been left out."] : null,
        source.review ? ["Record a decision.", "Pick a folder and use Your decision in the Details panel. Decisions are kept as a log and are never overwritten."] : null,
        ["Take it with you.", "Download saves the files on show, or a summary of every folder, as a spreadsheet."],
        source.findings ? ["Look for signs of an intrusion.", "Investigate, at the top, reads the same listing for the files an investigator asks about: tools that ran, remote access, things set to start by themselves, saved passwords and more. It puts them on a time line and gives a checklist to work through. A $MFT gives the most, because it has created and last opened times and deleted records."] : null];
      main.replaceChildren(el("div", { className: "guide" },
        el("div", { className: "results-top" }, el("h2", {}, "How it works"), el("button", { type: "button", onclick: () => openFolder(at().folder) }, icon("close"), "Close")),
        el("p", {}, "This page reads a list of file and folder names and marks the files whose names suggest personal data. No file is opened, so the results are a guide to what to check. They do not prove what a file holds."),
        el("p", {}, el("button", { type: "button", className: "main-button", onclick: () => startTour() }, "Take the tour")),
        el("h3", {}, "What the labels mean"),
        el("dl", {}, ...LABELS.flatMap(([s, about]) => [el("dt", {}, pill(s)), el("dd", {}, about)])),
        source.index ? el("p", {}, el("button", { type: "button", className: "link", onclick: () => openIndex() }, "See what counts as High, Medium and Low")) : "",
        el("h3", {}, "How to use it"),
        el("ol", {}, ...steps.filter(Boolean).map(([lead, rest]) => el("li", {}, el("b", {}, lead), " " + rest))),
        el("h3", {}, "How a file gets its label"),
        el("p", {}, "Each rule is a list of words for one type of record. A file takes the most sensitive rule that matches a whole word in its own name or in a folder above it, and the details pane says which word that was."),
        el("p", {}, "The likelihood figures are for a folder. They go up with the number of files and the number of different rules that point to the same group of records, such as Government ID."),
        el("h3", {}, "How sure a match is"),
        el("p", {}, `A match says a word points to a kind of record. Its confidence says how good that evidence is, from 0 to ${MOST} points. ${STRONG_FROM} and ${MOST} are called Strong, ${FAIR_FROM} and ${FAIR_FROM + 1} Fair, and less than that Weak. The three small bars beside a file\u2019s type show which, and the Details panel lists where the points came from.`),
        el("dl", { className: "points" },
          el("dt", {}, "Where the word is"), el("dd", {}, "2 points in the file\u2019s own name, 1 in the name of the folder the file is in, none in a folder further up."),
          el("dt", {}, "What the word is"), el("dd", {}, "3 points for an ID number or an email address. 2 for a phrase, a code such as P45, or a number plate. 1 for one word of six letters or more, or a person\u2019s name. None for one short word such as \u201Cbank\u201D, which can mean other things."),
          el("dt", {}, "The type of file"), el("dd", {}, "1 point for a document, spreadsheet, email or picture."),
          el("dt", {}, "Agreement"), el("dd", {}, "1 point when a second rule matched too, or when the name and a folder say the same thing."),
          el("dt", {}, "Nothing else in the name"), el("dd", {}, "1 point when the name is nothing but the word: a folder called HR, not \u201CHR lunch menu\u201D.")),
        el("p", {}, `A match never has more than ${MOST} points.`),
        el("p", {}, "Sensitivity and confidence are separate. \u201CBank\u201D in a folder five levels up is still a Medium match, but a weak one.")));
    }

    // ------------------------------------------------------------ explainers

    // A small "?" beside the name of a kind of record. It opens a card: what the record is, why it matters, what
    // it cannot say, where it lives and how to look at it yourself. One beside each kind, not one on every row,
    // and nothing a person needs is only in the card.
    const LEARN = source.learn || {};
    const SRC_LEARN = { mft: "mft", journal: "journal", prefetch: "prefetch", bin: "bin", registry: "registry", logs: "logs", srum: "srum", links: "links", tasks: "tasks", history: "powershell", browser: "browser", tools: "remote-tools", ual: "ual", amcache: "amcache", weblog: "weblog", live: "collection" };
    // What each kind of record is called on the filters of Investigate, in the order they are shown.
    const RECORDS = { mft: "File list", journal: "Change journal", prefetch: "Prefetch", amcache: "Amcache", registry: "Registry", logs: "Event logs", srum: "SRUM", browser: "Browser history", links: "Shortcuts", tasks: "Scheduled tasks", history: "PowerShell history", tools: "Tool logs", weblog: "Web server logs", bin: "Recycle Bin", ual: "Server access" };
    const RULE_LEARN = [[/^(?:pf-|prefetch$)/, "prefetch"], [/^(?:amcache|pca)$/, "amcache"], [/^ps-(?:history|logs)$/, "powershell"], [/hives$|^hive-copy$/, "registry"], [/^srum$/, "srum"],
      [/^(?:event-logs|rdp-logs|persist-logs|device-logs|share-logs|sysmon)$/, "logs"], [/^recent-lnk$/, "links"], [/^jump-lists$/, "jumplists"], [/^(?:tasks|task-softwareprotection|job-files)$/, "tasks"],
      [/^recycle$/, "bin"], [/^defender/, "defender"], [/^usb-log$/, "usb"], [/^backdated$/, "timestamps"], [/^(?:startup|gp-scripts|office-startup)$/, "autostart"]];
    // Places to read more, and the tools that open the record. Each opens in a new tab.
    const readMore = (x) => (x.more || []).flatMap(([label, href], i) => [i ? " · " : "", el("a", { href, target: "_blank", rel: "noopener noreferrer" }, label)]);
    const learnOf = (rule) => rule.learn || (RULE_LEARN.find(([rx]) => rx.test(rule.id)) || [])[1] || "";
    let aboutOpen = null;
    function closeAbout() {
      if (!aboutOpen) return null;
      const { card, button } = aboutOpen;
      aboutOpen = null;
      card.remove();
      button.ariaExpanded = "false";
      return button;
    }
    function explain(id) {
      const x = LEARN[id];
      if (!x) return "";
      const button = el("button", { type: "button", className: "about", ariaLabel: "About " + x.name, title: "About " + x.name, ariaExpanded: "false" }, "?");
      button.onclick = (e) => {
        e.stopPropagation();
        e.preventDefault();
        const again = aboutOpen && aboutOpen.button === button;
        closeAbout();
        if (again) return;
        const shut = el("button", { type: "button", className: "icon-button", ariaLabel: "Close", onclick: () => { const b = closeAbout(); if (b) b.focus(); } }, icon("close"));
        const card = el("div", { className: "about-card", role: "dialog", ariaLabel: "About " + x.name, tabIndex: -1 },
          el("div", { className: "about-top" }, el("b", {}, x.name), shut),
          el("p", {}, x.what),
          el("dl", {}, el("dt", {}, "Why it matters"), el("dd", {}, x.why), el("dt", {}, "What it cannot tell you"), el("dd", {}, x.cannot),
            el("dt", {}, "Where it lives"), el("dd", {}, el("code", {}, x.where)), el("dt", {}, "Look for yourself"), el("dd", {}, x.look),
            ...(x.more && x.more.length ? [el("dt", {}, "Read more, and the tools"), el("dd", { className: "more-links" }, ...readMore(x))] : [])));
        card.onclick = (ev) => ev.stopPropagation();
        card.onkeydown = (ev) => { if (ev.key === "Escape") { ev.stopPropagation(); shut.click(); } };
        root.append(card);
        if (innerWidth > 640) { // on a phone the style sheet puts it along the bottom
          const at = button.getBoundingClientRect(), w = card.offsetWidth, h = card.offsetHeight;
          card.style.left = Math.max(8, Math.min(at.left - 14, innerWidth - w - 8)) + "px";
          card.style.top = (at.bottom + h + 12 < innerHeight ? at.bottom + 8 : Math.max(8, at.top - h - 8)) + "px";
        }
        button.ariaExpanded = "true";
        aboutOpen = { card, button };
        card.focus();
      };
      return button;
    }
    addEventListener("click", closeAbout);

    // ------------------------------------------------------------ investigate

    // What the artefact rules found, read once. ``items`` are the findings in time order.
    let found = null, signs = null;
    const flagged = new Map(), inv = { view: "time", zoom: "", series: "days", picked: 0, from: new Set(), calm: false, relevant: false, aside: false, dates: null, near: "all" };
    // The kinds of record a finding was seen in.
    function seenBy(f) {
      if (f.event) return new Set([f.event.src]);
      const out = new Set((f.said || []).map((x) => x.src));
      if (!f.source) out.add("mft");
      if (f.log || f.source === "journal") out.add("journal");
      if (f.ran) out.add("prefetch");
      if (f.source === "bin") out.add("bin");
      return out;
    }
    function arrange(data) {
      const rules = new Map(data.catalogue.rules.map((r) => [r.id, r])), order = new Map(data.catalogue.questions.map((q, i) => [q.id, i])), span = spanOf(inv.dates);
      // A file that two rules found has the records of both.
      const byPath = new Map(), pathOf = (f) => (f.event || !f.name ? "" : (f.folder + "\\" + f.name).toLowerCase());
      for (const f of data.findings) { const p = pathOf(f); if (p) byPath.set(p, [...(byPath.get(p) || []), ...timesOf(f)]); }
      if (!data.newest) data.newest = data.findings.reduce((n, f) => timesOf(f).reduce((m, t) => (t > m && t < Date.now() + 864e5 ? t : m), n), 0);
      const items = [];
      for (const f of data.findings) {
        const rule = rules.get(f.rule), own = V.timeOf(f.when), late = V.timeOf(f.modified), early = V.timeOf(f.first), t = placeOf(f, byPath.get(pathOf(f)) || timesOf(f), span);
        if (t === undefined) continue;
        // The stretch a finding covers: first run to last run, or the oldest to the newest of many files.
        let from = null, to = null;
        if (t === null || t !== own) from = null;
        else if (rule.many && early !== null && early < t) { from = early; to = t; }
        else if (rule.clock === "created" && late !== null && late > t + 60e3) { from = t; to = late; }
        else if (f.event && early !== null && early < t) { from = early; to = t; } // the first to the last time it happened
        items.push({ f, rule, q: order.get(rule.question), t, from, to, in: seenBy(f) });
      }
      // Each run that Prefetch kept is a mark of its own, on the file that records it.
      const recorded = new Set(data.findings.filter((f) => /\.pf$/i.test(f.name)).map((f) => f.name.toLowerCase()));
      for (const it of [...items]) {
        const ran = it.f.ran;
        if (!ran || (!/\.pf$/i.test(it.f.name) && ran.files.some((x) => recorded.has(x.file.toLowerCase())))) continue;
        for (const stamp of ran.runs) {
          const t = V.timeOf(stamp);
          if (t !== null && (!span || inSpan(span, t)) && (it.t === null || Math.abs(t - it.t) > 60e3)) items.push({ f: it.f, rule: it.rule, q: it.q, t, from: null, to: null, run: stamp, in: it.in });
        }
      }
      data.items = items.sort((a, b) => (a.t === null) - (b.t === null) || a.t - b.t || a.f.id - b.f.id);
      data.items.forEach((it, index) => { it.index = index; });
      tally(data);
    }
    // Triage marks the files a stronger rule points at, or a person marked relevant, without what was set aside.
    function tally(data) {
      const strong = data.items.filter((it) => !it.run && (data.relevant[it.f.key] || (it.rule.weight >= 2 && !it.f.calm && !data.aside[it.f.key])));
      flagged.clear();
      for (const it of strong) if (!it.f.gone && it.f.name && !it.f.event) flagged.set(((it.f.folder ? it.f.folder + "\\" : "") + it.f.name).toLowerCase(), it);
      signs = strong.length;
    }
    function findings() {
      if (!found) {
        found = source.findings().then((data) => {
          if (!data.ready) return data;
          data.relevant = data.relevant || {};
          data.aside = data.aside || {};
          arrange(data);
          if (inv.kept) inv.kept = false;
          else { inv.picked = Math.max(0, data.items.findIndex((it) => it.rule.weight === 3 && !it.f.calm)); inv.fresh = true; }
          return data;
        });
        found.catch(() => { found = null; });
      }
      return found;
    }
    const MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"], DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const press = (box, keys, key) => [...box.children].forEach((b, i) => { b.ariaPressed = String(keys[i] === key); });

    async function investigate(mine) {
      const data = await findings();
      if (mine !== turn) return;
      const top = el("div", { className: "results-top" }, el("h2", {}, "Investigate"), el("button", { type: "button", onclick: () => openFolder(at().folder) }, icon("close"), "Back to Triage"));
      if (!data.ready) return main.replaceChildren(top, el("p", { className: "notice" }, data.why));
      const items = data.items, questions = data.catalogue.questions;
      const about = el("p", { className: "small" }, data.evidence ? "Trawl has read names, sizes and times, and the records Windows keeps about this machine. It has not opened any document. Each finding says what it shows and what it cannot."
        : "Trawl has read names, sizes and times only, not what is inside any file. Each finding says what it shows and what it cannot.");
      if (!data.findings.length) return main.replaceChildren(top, el("p", { className: "empty" }, `None of the ${num(data.catalogue.rules.length)} kinds of file Investigate looks for are among the ${plural(data.examined, "file")} in this listing. A $MFT of a system drive gives the most.`), about);
      const { cells } = await source.cells({ folder: 0 });
      if (mine !== turn) return;

      const has = data.evidence || {};
      // What a mark is called when it is not a file: what happened, and to whom.
      const label = (it) => it.f.name || (it.f.event ? it.f.event.what + (it.f.event.who ? ", " + it.f.event.who : "") : "");
      const seenIn = (f) => (f.event ? f.event.by : f.source === "record" ? "Not in the file list" : f.source === "journal" ? "Only in the change journal" : f.source === "bin" ? "Recycle Bin record" : f.gone ? "Deleted record" : "");
      // With Prefetch read, a mark on the time line is a finding or one run of a program.
      const marks = items.some((it) => it.run) ? "marks" : "findings";
      // What is on show: findings from the chosen records, without the ones that look ordinary unless asked for.
      const ordinary = data.findings.filter((f) => f.calm).length, known = new Set(data.findings.map((f) => f.rule)), within = spanOf(inv.dates);
      const isRelevant = (f) => !!data.relevant[f.key], isAside = (f) => !!data.aside[f.key];
      // One marked relevant is there whatever it looks like, and one set aside is not, unless it is asked for.
      const wanted = (it) => (isRelevant(it.f) || (!inv.relevant && (inv.calm || !it.f.calm) && (inv.aside || !isAside(it.f))));
      const onShow = (it) => wanted(it) && (!inv.from.size || [...inv.from].some((k) => it.in.has(k)));
      const files = (some) => new Set(some.map((it) => it.f)).size;
      let shownNow = [], groups = new Map();
      function regroup() {
        shownNow = [];
        groups = new Map();
        items.forEach((it, i) => { if (!onShow(it)) return; shownNow.push(i); if (!groups.has(it.rule.id)) groups.set(it.rule.id, { rule: it.rule, q: it.q, at: [] }); groups.get(it.rule.id).at.push(i); });
      }
      // The filters: one press for each kind of record, as many as wanted. None pressed is everything.
      const records = Object.keys(RECORDS).filter((k) => k === "mft" || has[k]);
      for (const k of [...inv.from]) if (!records.includes(k)) inv.from.delete(k);
      const picker = el("div", { className: "inv-from", role: "group", ariaLabel: "Which records to show findings from" });
      function paintPicker() {
        const n = new Map();
        for (const it of items) if (!it.run && wanted(it)) for (const k of it.in) n.set(k, (n.get(k) || 0) + 1);
        const pill = (words, on, run, count, title) => el("button", { type: "button", ariaPressed: String(on), title: title || "", className: count === 0 ? "none" : "", onclick: run }, words, count === undefined ? "" : el("i", {}, num(count)));
        picker.replaceChildren(...(records.length > 1 ? [el("b", {}, "Show"), pill("Everything", !inv.from.size, () => { inv.from.clear(); refilter(); }),
          // The ones with something first. The rest stay, quieter: their records are still in the list under the time line.
          ...[...records.filter((k) => n.get(k)), ...records.filter((k) => !n.get(k))].map((k) => pill(RECORDS[k], inv.from.has(k), () => { if (inv.from.has(k)) inv.from.delete(k); else inv.from.add(k); refilter(); }, n.get(k) || 0))] : []),
          el("span", { className: "calm" },
            data.findings.some(isRelevant) || inv.relevant ? pill("Relevant", inv.relevant, () => { inv.relevant = !inv.relevant; refilter(); }, files(items.filter((it) => isRelevant(it.f))), "Show only the findings you marked relevant.") : "",
            ordinary ? pill("Looks ordinary", inv.calm, () => { inv.calm = !inv.calm; refilter(); }, files(items.filter((it) => it.f.calm)), "Findings with an everyday explanation. They are left out until you ask for them, and each says why.") : "",
            data.findings.some(isAside) || inv.aside ? pill("Not relevant", inv.aside, () => { inv.aside = !inv.aside; refilter(); }, files(items.filter((it) => isAside(it.f))), "Findings you set aside. They are left out until you ask for them, and each can be put back.") : ""));
      }
      // The dates: a finding stays when any record of it is in them, not only its own date, which can be years older.
      const dater = el("div", { className: "inv-from inv-dates", role: "group", ariaLabel: "Which dates to show findings from" }), told = el("span", { className: "small", role: "status" });
      let dating = 0;
      const lastDays = (n) => ({ from: V.dayOf(data.newest - (n - 1) * 864e5), to: V.dayOf(data.newest) });
      const same = (a, b) => (a ? a.from + ".." + a.to : "") === (b ? b.from + ".." + b.to : "");
      const day = (which, words) => el("label", {}, words, el("input", { type: "date", className: which, value: (inv.dates && inv.dates[which]) || "", min: "1980-01-01", max: "2099-12-31", onchange: () => {
        clearTimeout(dating);
        // A year being typed is a date at every key, so wait for a whole one, and for a pause.
        dating = setTimeout(() => {
          const [from, to] = ["from", "to"].map((k) => dater.querySelector("input." + k).value);
          if ([from, to].some((d) => d && d < "1980")) return;
          if (from && to && from > to) { told.textContent = "The first date is after the last one."; return; }
          setDates(from || to ? { from, to } : null, ".inv-dates input." + which);
        }, 700);
      } }));
      const setDates = (dates, then, open) => guard(async () => {
        clearTimeout(dating);
        const was = open ? { f: open } : items[inv.picked];
        if (same(dates, inv.dates)) return;
        inv.dates = dates;
        arrange(data);
        const at_ = was ? data.items.findIndex((it) => it.f === was.f && it.run === was.run) : -1;
        inv.picked = at_ >= 0 ? at_ : Math.max(0, data.items.findIndex((it) => it.rule.weight === 3 && !it.f.calm && !isAside(it.f)));
        inv.zoom = dates ? "all" : "";
        inv.quick = true;
        paintBars();
        await repaint(then || ".inv-dates button[aria-pressed=true]");
        if (then) main.querySelector(then)?.focus();
        note();
      })();
      function paintDates() {
        const pill = (words, dates, title) => el("button", { type: "button", ariaPressed: String(same(dates, inv.dates)), title: title || "", onclick: () => setDates(dates) }, words);
        dater.replaceChildren(el("b", {}, "Dates"), pill("All", null),
          ...(data.newest ? [7, 30, 90].map((n) => pill(`Last ${n} days`, lastDays(n), `Counted back from ${V.sayTime(data.newest, false)}, the newest time in these findings`)) : []),
          day("from", "From"), day("to", "To"), told);
        if (!within) { told.textContent = ""; return; }
        const passing = data.findings.filter((f) => onShow({ f, in: seenBy(f) })).length, here_ = files(items.filter(onShow)), undated = files(items.filter((it) => it.t === null && onShow(it)));
        told.textContent = `${num(here_)} of ${num(passing)} findings have a record in these dates.${undated ? ` ${num(undated)} with no date ${undated === 1 ? "is" : "are"} among them.` : ""}`;
      }
      function refilter() {
        const at_ = [...picker.querySelectorAll("button")].indexOf(document.activeElement);
        regroup();
        paintPicker();
        paintDates();
        if (at_ >= 0) picker.querySelectorAll("button")[at_]?.focus();
        chart.only((i) => onShow(items[i]));
        if (shownNow.length && !(items[inv.picked] && onShow(items[inv.picked]))) inv.picked = shownNow.find((i) => items[i].rule.weight === 3) ?? shownNow[0];
        chart.pick(inv.picked, false);
        paintFinding();
        paintList();
        paintNear();
        note();
      }
      regroup();
      if (shownNow.length && !(items[inv.picked] && onShow(items[inv.picked]))) inv.picked = shownNow[0];
      const stageBox = el("div", { className: "inv-stage" }), range = el("span", { role: "status" }), finding = el("section", { className: "finding", ariaLabel: "The chosen finding" });
      const list = el("aside", { className: "inv-list", ariaLabel: "Checklist" });
      // Up close, the findings in view are also listed in the order they happened.
      const near = el("section", { className: "inv-near", ariaLabel: "Findings in view, in time order", hidden: true });
      let inView = null, nearTimer = 0;
      // Up close: the findings in view and, from a collection, everything else its evidence saw, in the order it happened.
      const kinds = source.events ? records.filter((k) => k !== "mft") : [];
      inv.q = inv.q || "";
      // SRUM counts every program every hour, which buries the rest, so it is only listed when it is asked for.
      const wantedKinds = () => (inv.near === "findings" ? [] : inv.from.size ? kinds.filter((k) => inv.from.has(k)) : kinds.filter((k) => k !== "srum"));
      const close = () => inv.view === "time" && !!inView && inView[1] - inView[0] <= 3 * 864e5;
      const nearKey = () => (inView ? [Math.floor(inView[0] / 1000), Math.ceil(inView[1] / 1000), inv.q, wantedKinds().join(" ")].join("|") : "");
      let seen = { key: "", rows: [], total: 0 }, asked = "", typing = 0;
      const nearTitle = el("h3", {}), nearRows = el("div", {});
      const chips = V.choice("What to list", [["all", "Every record"], ["findings", "Findings only"]], inv.near, (k) => { inv.near = k; paintNear(); });
      chips.classList.add("near-kinds");
      const filter = el("input", { type: "search", placeholder: "Filter by name", ariaLabel: "Filter the list by name", value: inv.q, oninput: () => { clearTimeout(typing); typing = setTimeout(() => { inv.q = filter.value.trim(); paintNear(); }, 200); } });
      near.replaceChildren(el("div", { className: "near-top" }, nearTitle, explain("timeline"), ...(kinds.length ? [chips, filter] : [])), nearRows);
      const SOURCES = { journal: "Journal", prefetch: "Prefetch", bin: "Recycle Bin", registry: "Registry", amcache: "Amcache", logs: "Event log", srum: "SRUM", links: "Shortcut", tasks: "Task", history: "PowerShell", browser: "Browser", tools: "Tool log", weblog: "Web log", ual: "Server access" };
      const openedButton = el("button", { type: "button", className: "link", hidden: true }, "List the files last opened in this period");
      const keepButton = el("button", { type: "button", className: "link", hidden: true }, "Keep only findings from this period");
      const crumbs = el("nav", { className: "inv-crumbs", ariaLabel: "Where on the time line" });
      main.replaceChildren(top,
        el("p", {}, `${plural(data.findings.length - ordinary, "finding")}${ordinary ? `, and ${num(ordinary)} more that ${ordinary === 1 ? "looks" : "look"} ordinary,` : ""} from ${plural(known.size, "kind")} of file, out of ${plural(data.examined, "file")} looked at${data.gone ? ", " + num(data.gone) + " of them deleted records" : ""}. ${data.utc ? "Times are UTC." : "Times are as the listing gives them."}${records.length > 1 ? ` The buttons below choose which records to look at${data.utc ? "" : "; their times are UTC"}.` : ""}`, explain("timestamps")),
        data.partial ? el("p", { className: "notice" }, "This listing holds only the records Chainsaw flagged, so most of what Investigate looks for will not be in it.") : "",
        picker, dater, el("div", { className: "inv-layout" }, el("div", { className: "inv-main" }, crumbs, el("p", { className: "inv-range small" }, range, openedButton, keepButton), stageBox, near, finding), list), about);
      // Every finding is outside the chosen dates: there is nothing to draw, but the way back is still there.
      if (!items.length) {
        paintPicker();
        paintDates();
        return main.querySelector(".inv-layout").replaceWith(el("p", { className: "empty" }, "No finding has a record in these dates. Choose other dates, or press All."));
      }

      const chart = V.investigate(stageBox, {
        questions, cells, days: data.days, opened: data.opened, changes: data.changes || [],
        marks: items.map((it) => ({ q: it.q, t: it.t, from: it.from, to: it.to, gone: !!it.f.gone, off: !onShow(it), weight: it.rule.weight, checked: !!data.checked[it.rule.id],
          tip: [it.rule.title, label(it) + (it.run ? " ran" : it.f.files > 1 ? " and " + num(it.f.files - 1) + " more" : it.f.event && it.f.event.n > 1 ? ", " + num(it.f.event.n) + " times" : ""), it.t === null ? "No date" : V.sayTime(it.t),
            it.run ? "From its Prefetch file" : seenIn(it.f)] })),
      }, {
        pick: (i) => choose(i),
        brushed: (zoom) => { inv.zoom = zoom; },
        range(from, to, all, shown, closest) {
          press(zooms, ["all", "week", "day"], all ? "all" : inv.zoom);
          const length = to - from, at = (unit) => length > unit * 0.5 && length <= unit * 1.5;
          press(levels, LEVEL_KEYS, at(30 * 864e5) ? "month" : at(864e5) ? "day" : at(36e5) ? "hour" : length <= 9e4 ? "minute" : "");
          // Where this is: all dates, then the month, the day and the hours, each a way back out.
          const a = new Date(from), b = new Date(to - 1), y = a.getUTCFullYear(), m = a.getUTCMonth(), oneMonth = !all && y === b.getUTCFullYear() && m === b.getUTCMonth(), oneDay = oneMonth && a.getUTCDate() === b.getUTCDate();
          const hop = (stretch) => () => { inv.zoom = "custom"; chart.zoom(stretch); }, clockOf = (ms) => new Date(ms).toISOString().slice(11, length < 6e5 ? 19 : 16);
          const trail = [["All dates", all ? null : () => { inv.zoom = "all"; chart.zoom("all"); }]];
          if (oneMonth) trail.push([`${MONTH_NAMES[m]} ${y}`, hop([Date.UTC(y, m, 1), Date.UTC(y, m + 1, 1)])]);
          if (oneDay) trail.push([`${DAY_NAMES[a.getUTCDay()]} ${a.getUTCDate()} ${MONTH_NAMES[m].slice(0, 3)}`, hop([Date.UTC(y, m, a.getUTCDate()), Date.UTC(y, m, a.getUTCDate() + 1)])]);
          if (oneDay && length < 864e5 * 0.98) trail.push([`${clockOf(from)} to ${clockOf(to)}`, null]);
          crumbs.replaceChildren(...trail.flatMap(([text, run], i) => [i ? el("span", { ariaHidden: "true" }, "\u203a") : "", i === trail.length - 1 || !run ? el("b", {}, text) : el("button", { type: "button", className: "link", onclick: run }, text)]));
          wider.disabled = all;
          closer.disabled = closest;
          const seconds = (ms) => (to - from < 6e5 ? ":" + String(new Date(ms).getUTCSeconds()).padStart(2, "0") : "");
          const end = V.sayTime(to) + seconds(to), sameDay = V.dayOf(from) === V.dayOf(to);
          range.textContent = `${V.sayTime(from)}${seconds(from)} to ${sameDay ? end.slice(V.sayTime(to, false).length + 1) : end}${data.utc ? " UTC" : ""}, ${V.sayLength(to - from)}. ${shown === shownNow.length ? "All" : num(shown) + " of " + num(shownNow.length)} ${marks} in view. Scroll or double-click to zoom in, drag to move. `;
          inView = inv.span = [from, to];
          note();
          // The first time, start on the first strong finding in view, not on one from years before.
          if (inv.fresh) {
            inv.fresh = false;
            const first = items.findIndex((it) => it.rule.weight === 3 && onShow(it) && it.t !== null && it.t >= from && it.t <= to);
            if (first >= 0 && first !== inv.picked) choose(first);
          }
          clearTimeout(nearTimer);
          nearTimer = setTimeout(paintNear, 150);
          openedButton.hidden = !data.opened.length;
          const period = { from: V.dayOf(Math.max(from, 0)), to: V.dayOf(to - 1) };
          keepButton.hidden = all || same(period, inv.dates);
          keepButton.onclick = () => setDates(period);
          openedButton.onclick = () => find({ opened: V.dayOf(Math.max(from, 0)) + ".." + V.dayOf(to) }, 0);
        },
      });
      if (!chart.hasDates) inv.view = "question";
      const span = inv.zoom === "custom" ? inv.span : null; // as close as it was left
      if (!inv.zoom || (inv.zoom === "custom" && !span)) inv.zoom = chart.start;
      const zooms = V.choice("How much time to show", [["all", "Everything"], ["week", "Busiest week"], ["day", "Busiest day"]], inv.zoom, (k) => { inv.zoom = k; chart.zoom(k); });
      const wider = el("button", { type: "button", ariaLabel: "Zoom out", title: "Zoom out", onclick: () => chart.wider() }, "\u2212");
      const closer = el("button", { type: "button", ariaLabel: "Zoom in", title: "Zoom in", onclick: () => chart.closer() }, "+");
      const steps = el("div", { className: "choice inv-zoom", role: "group", ariaLabel: "Zoom the time line" }, wider, closer);
      // How close to look, around the finding that is open when it is in view.
      const LEVEL_KEYS = ["month", "day", "hour", "minute"], LEVEL_LENGTH = { month: 30 * 864e5, day: 864e5, hour: 36e5, minute: 6e4 };
      const levels = V.choice("How close to look", [["month", "Month"], ["day", "Day"], ["hour", "Hour"], ["minute", "Minute"]], "", (k) => {
        const open = items[inv.picked], mid = open && open.t !== null && inView && open.t >= inView[0] && open.t <= inView[1] ? open.t : undefined;
        inv.zoom = "custom";
        chart.span(LEVEL_LENGTH[k], mid);
      });
      const counts = [["days", "Files changed"], ...(data.changes?.length ? [["changes", "Journal changes"]] : []), ...(data.opened.length ? [["opened", "Sensitive files opened"]] : [])];
      if (!counts.some(([k]) => k === inv.series)) inv.series = "days";
      const under = V.choice("What to count underneath", counts, inv.series, (k) => { inv.series = k; chart.series(k); });
      const tools = () => { zooms.hidden = steps.hidden = levels.hidden = under.hidden = crumbs.hidden = inv.view !== "time"; if (counts.length < 2) under.hidden = true; if (inv.view !== "time") { range.textContent = "Each cluster is one question. The strongest findings are at its centre. "; openedButton.hidden = keepButton.hidden = near.hidden = true; } };
      options.append(...(chart.hasDates ? [V.choice("How to arrange the findings", [["time", "By time"], ["question", "By question"]], inv.view, (k) => { inv.view = k; tools(); chart.show(k); })] : []), zooms, steps, levels, under);
      tools();
      chart.series(inv.series);
      if (inv.jump && chart.hasDates) { inv.zoom = "custom"; chart.zoom([inv.jump - 18e5, inv.jump + 18e5], false); }
      else if (inv.zoom !== "all") chart.zoom(span || inv.zoom, false);
      inv.jump = 0;
      if (inv.quick) chart.show(inv.view, false); // the dates changed: no need to see it all arrive again
      else chart.open(inv.view);
      inv.quick = false;

      function choose(i, scroll) {
        inv.picked = i;
        chart.pick(i);
        paintFinding();
        paintList();
        paintNear();
        note();
        if (scroll) stageBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }
      const setCheck = (rule, on) => guard(async () => {
        data.checked = (await source.check({ rule: rule.id, on })).checked;
        readChoices();
        items.forEach((it, i) => { if (it.rule.id === rule.id) chart.checked(i, on); });
        paintFinding();
        paintList();
      })();
      // Mark one finding "relevant" or "aside", or take its mark off. One set aside goes, so the next one is opened,
      // with the way back at the top. One marked relevant stays open, for a note.
      const setMark = (f, as, why = "") => guard(async () => {
        const held = finding.contains(document.activeElement) || list.contains(document.activeElement), key = document.activeElement?.dataset?.mark || "aside", on = as === "aside";
        const place = shownNow.indexOf(inv.picked), next = shownNow.slice(place + 1).find((i) => items[i].f !== f) ?? shownNow.slice(0, Math.max(0, place)).reverse().find((i) => items[i].f !== f), stays = !on || inv.aside || isAside(f);
        Object.assign(data, await source.mark({ key: f.key, as, why }));
        readChoices();
        if (!data.findings.some(isRelevant)) inv.relevant = false;
        tally(data);
        paintBars();
        inv.last = on ? f.key : null;
        if (!stays && next !== undefined) inv.picked = next;
        refilter();
        if (held && !app.contains(document.activeElement)) finding.querySelector(`[data-mark="${key}"]`)?.focus({ preventScroll: true });
      })();
      // Saved without drawing the finding again: leaving the box is often the start of a click on something beside it.
      const markOn = (f) => data.relevant[f.key] || data.aside[f.key] || ["", ""];
      const setNote = (f, why) => guard(async () => {
        Object.assign(data, await source.mark({ key: f.key, as: isRelevant(f) ? "relevant" : "aside", why }));
        readChoices();
        const shown = list.querySelector(`[data-why="${f.key}"]`);
        if (shown) shown.textContent = noteText(f);
      })();
      const noteText = (f) => markOn(f)[1] || (isRelevant(f) ? "No note" : "No reason given");
      const noteBox = (f) => el("label", { className: "why" }, isRelevant(f) ? "Note (optional)" : "Why (optional)", el("input", { type: "text", maxLength: 300, value: markOn(f)[1],
        placeholder: isRelevant(f) ? "Such as: run an hour after the sign-in" : "Such as: installed by IT in 2020", onchange: (e) => setNote(f, e.target.value) }));
      const markButton = (f, as, words, off, title) => {
        const on = as === "relevant" ? isRelevant(f) : isAside(f), b = el("button", { type: "button", className: "mark-" + as, title, onclick: () => setMark(f, on ? "" : as) }, on ? off : words);
        if (as === "relevant") b.ariaPressed = String(on);
        b.dataset.mark = as;
        return b;
      };
      // The one just set aside, while another finding is open.
      function justNow(open) {
        const f = inv.last && isAside({ key: inv.last }) && (!open || open.key !== inv.last) ? data.findings.find((x) => x.key === inv.last) : null;
        if (!f) return "";
        const rule = data.catalogue.rules.find((r) => r.id === f.rule);
        return el("div", { className: "set-aside", role: "status" }, el("p", {}, el("b", {}, "Set aside as not relevant: "), rule.title + (label({ f }) ? ", " + label({ f }) : "") + ". "), noteBox(f), el("button", { type: "button", onclick: () => setMark(f, "") }, "Undo"));
      }

      function paintFinding() {
        if (!shownNow.length) return finding.replaceChildren(justNow(), el("p", { className: "empty" }, inv.relevant ? "None of the findings you marked relevant are here. Press Relevant above to see the others." : items.some((it) => isAside(it.f)) ? "Nothing is left here. Press Not relevant above to see what was set aside."
          : "None of the findings come from these records. The records themselves are in the Toolkit, and in the list above when the time line is zoomed in to three days or less."));
        const it = items[Math.min(inv.picked, items.length - 1)], f = it.f, r = it.rule, done = !!data.checked[r.id], more = data.totals[r.id] || 0;
        const times = r.times || ["Created", "Last changed"], event = f.event, record = f.source === "record";
        const which = [[r.clock === "created" ? f.created : r.clock === "accessed" ? f.accessed : r.clock === "born" ? "" : f.modified, r.clock === "created" ? times[0] : r.clock === "accessed" ? "Last opened" : times[1]],
          [f.born, "Name written here"], [f.created, times[0]], [f.modified, times[1]], [f.accessed, "Last opened"], [f.changed, "Record changed"]].find(([value]) => value && value === f.when);
        const row = (label, value) => value ? el("tr", {}, el("th", { scope: "row" }, label), el("td", {}, clock(value))) : "";
        const journal = f.source === "journal", bin = f.source === "bin";
        const when = it.run ? [el("b", {}, clock(it.run)), " ran, by its Prefetch file"]
          : event ? [f.when ? el("b", {}, clock(f.when)) : "No time is kept for this", event.n > 1 ? `, the last of ${num(event.n)} times` : ""]
          : record ? [f.when ? el("b", {}, clock(f.when)) : "No time is kept for this", f.when ? " last named in a record" : ""]
          : journal ? [el("b", {}, clock(f.when)), f.gone ? " deleted or renamed away" : " last seen"]
            : bin ? [el("b", {}, clock(f.when)), " sent to the Recycle Bin"]
              : [which ? el("b", {}, clock(f.when)) : "No date in this listing", which ? " " + which[1].toLowerCase() : ""];
        const tag = seenIn(f);
        // Some records give their reasons in one line. They read better as a list.
        const [said, whys] = event ? event.detail.split(/\. Why it stands out: /) : [""], reasons = whys ? whys.replace(/\.\s*$/, "").split("; ") : null;
        const place = shownNow.indexOf(it.index), step = (by) => el("button", { type: "button", className: "step", disabled: shownNow[place + by] === undefined, onclick: () => choose(shownNow[place + by]) }, by < 0 ? "Previous" : "Next");
        const mark = el("button", { type: "button", className: "main-button", ariaPressed: String(done), onclick: () => setCheck(r, !done) }, done ? icon("tick") : "", done ? "Checked" : "Mark as checked");
        const all = wholeOf(f), steps = storyOf(all, r), stamped = steps.map((x) => (x.t ? V.timeOf(x.t) : null)).filter((ms) => ms !== null);
        // Zoom the time line to the stretch this finding's records cover, with a little room either side.
        const onLine = stamped.length && chart.hasDates && inv.view === "time" ? el("button", { type: "button", className: "link", onclick: () => {
          const from = Math.min(...stamped), to = Math.max(...stamped), pad = Math.max(30 * 60e3, (to - from) * 0.1);
          inv.zoom = "custom";
          chart.zoom([from - pad, to + pad]);
          stageBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
        } }, "See it on the time line") : "";
        // Why it is here when its own date is outside the chosen ones.
        const inside = within ? steps.filter((x) => inSpan(within, V.timeOf(x.t))) : [], away = isAside(f), own = V.timeOf(f.when);
        const point = inside[0], did = point ? point.text.split(". ")[0].replace(/\.$/, "") : "";
        const dates = !within || it.run || inSpan(within, own) ? "" : el("p", { className: "finding-dates" },
          ...(point ? [el("b", {}, "In your dates: "), `${clock(point.t)}, ${did.charAt(0).toLowerCase()}${did.slice(1)} (${point.by})${inside.length > 1 ? `, and ${plural(inside.length - 1, "more record")} below` : ""}.`]
            : [own === null ? "It has no date, so it is kept whichever dates you choose." : `It happened from ${clock(f.first)} to ${clock(f.when)}, which takes in your dates.`]));
        finding.replaceChildren(
          justNow(f),
          el("div", { className: "finding-top" }, el("span", { className: "small" }, `${marks === "marks" ? "Mark" : "Finding"} ${num(place + 1)} of ${num(shownNow.length)}, in time order`), el("span", { className: "gap" }),
            source.mark ? markButton(f, "relevant", "Relevant", "Relevant", "A true positive: part of what happened. " + (report ? "The report lists it first. " : "") + "Press again to take the mark off.") : "",
            source.mark ? markButton(f, "aside", "Not relevant", "Put back", away ? "Show it with the others again" : "A false positive, or nothing to do with this case. It is set aside, and can be put back.") : "", step(-1), step(1)),
          away || isRelevant(f) ? el("div", { className: "set-aside" + (away ? "" : " kept") }, el("p", {}, el("b", {}, away ? "Set aside as not relevant" : "Marked relevant"), " on " + clock(markOn(f)[0]) + " UTC. " + (!report ? `It stays ${away ? "set aside" : "marked"} for this listing until ${away ? "it is put back" : "you take the mark off"}.` : away ? "The report lists it apart from the others." : "The report lists it first.")), noteBox(f)) : "",
          el("p", { className: "finding-q" }, el("i", { className: "dot q" + it.q }), questions[it.q].title, el("span", { className: "weight w" + r.weight }, WEIGHTS[r.weight])),
          el("h3", {}, r.title, explain(learnOf(r))),
          el("p", { className: "finding-when" }, ...when, tag ? el("span", { className: "gone-tag" }, tag) : ""),
          dates,
          f.name ? el("p", { className: "finding-path" }, (journal && f.log && !f.log.known ? "(folder not known)\\" : f.folder ? f.folder + "\\" : "") + f.name, journal || event || record ? "" : el("small", {}, " " + size(f.size))) : "",
          event ? el("p", { className: "finding-said" }, event.what, event.who ? " · " : "", event.who ? el("b", {}, event.who) : "", said ? " · " + said : "") : "",
          reasons ? el("ul", { className: "finding-why" }, ...reasons.map((x) => el("li", {}, x.charAt(0).toUpperCase() + x.slice(1)))) : "",
          event && event.command ? el("pre", { className: "cmd" }, event.command) : "",
          event && event.decoded && event.decoded !== event.command ? el("div", {}, el("p", { className: "small" }, "The same command, decoded:"), el("pre", { className: "cmd" }, event.decoded)) : "",
          f.calm ? el("p", { className: "finding-calm" }, el("b", {}, "Looks ordinary. "), f.calm) : "",
          record ? el("p", { className: "small" }, "The file list does not have this file. The records below still name it, which is how a tool that was deleted is often found.") : "",
          journal ? el("p", { className: "small" }, f.log && f.log.known ? "The file list no longer has this file. The change journal keeps names for longer than the drive does, but not sizes."
            : has.paths ? "The file list no longer has this file or its folder. The change journal keeps names for longer than the drive does, but not sizes."
              : "The file list has no file of this name. The journal gives a folder as a record number, and only a $MFT read with it says which folder that is.") : "",
          bin ? el("p", { className: "small" }, `This is where the file was before it was deleted. Its record in the Recycle Bin is ${f.binned}, and the file itself is the $R file beside it.`) : "",
          f.files > 1 ? el("p", { className: "small" }, `The newest of ${num(f.files)} files of this kind${f.first && f.first !== f.when ? ". The oldest is from " + clock(f.first) : ""}.`) : "",
          f.names && f.names.length ? el("details", { className: "finding-names" }, el("summary", {}, event ? "Name each one" : `Name the other ${num(f.files - 1)}`), el("ul", {}, ...f.names.map((n) => el("li", {}, n))), !event && f.files - 1 > f.names.length ? el("p", { className: "small" }, `And ${num(f.files - 1 - f.names.length)} more.`) : "") : "",
          more > data.catalogue.cap && !r.many ? el("p", { className: "small" }, `Only the newest ${num(data.catalogue.cap)} of ${num(more)} are shown.`) : "",
          el("div", { className: "finding-body" },
            el("div", { className: "finding-main" },
              el("p", { className: "finding-shows" }, r.shows),
              tilesOf(all, steps),
              steps.length ? el("h4", {}, "What happened, in order") : "",
              steps.length ? storyList(steps, it) : "",
              ...extrasOf(all),
              f.flags.includes("b") ? el("p", { className: "small" }, "The created time is earlier than the time the name was written to this folder. That happens when a file is copied or unpacked into place, and when times are changed on purpose.") : "",
              f.accessed ? el("p", { className: "small" }, "Last opened is the latest time only, and Windows does not always keep it up to date.") : ""),
            el("aside", { className: "finding-side" },
              ...nextOf(all, r),
              el("section", { className: "cannot" }, el("h4", {}, "What this cannot show"), el("p", {}, r.cannot)),
              yourself(f, r))),
          el("div", { className: "finding-buttons" }, mark, onLine, f.folder_seq >= 0 ? el("button", { type: "button", className: "link", onclick: () => openFolder(f.folder_seq) }, "Show its folder in Triage") : ""));
      }
      // What Trawl has already looked up about it, then what is left for a person to do, then the records to read.
      function nextOf(f, r) {
        const asks = asksOf(f), done = asks.filter((a) => a.answer), open = asks.filter((a) => !a.answer), out = [];
        const line = (a) => el("li", { className: a.answer ? "done" : "open" }, el("b", {}, a.q), el("span", {}, a.answer ? a.answer.charAt(0).toUpperCase() + a.answer.slice(1) : a.open),
          a.get && !a.answer ? el("button", { type: "button", className: "link", onclick: () => go({ place: "evidence", folder: at().folder }) }, a.get) : "");
        if (done.length) out.push(el("section", { className: "looked" }, el("h4", {}, "Already looked up for you"), el("ul", { className: "asks" }, ...done.map(line))));
        const ways = waysOf(f);
        out.push(el("section", { className: "next" }, el("h4", {}, done.length ? "Left for you to do" : "What to do next"), el("p", {}, leftToDo(r.next, f)), open.length ? el("ul", { className: "asks" }, ...open.map(line)) : ""));
        if (ways.length) out.push(el("section", { className: "to-kit" }, el("h4", {}, "Open its records in the Toolkit"), el("div", {}, ...ways.map(([words, tk]) => el("button", { type: "button", onclick: () => openTool(tk) }, words)))));
        return out;
      }
      // A rule's advice, without the steps Trawl has already taken with this collection.
      const TAKEN = [[/^Parse the Prefetch folder/, "prefetch"], [/^Look for a Prefetch file and an Amcache/, "prefetch amcache"], [/^Parse Amcache/, "amcache"], [/^Collect the log and read it with EvtxECmd/, "logs"], [/^Collect (?:NTUSER|SYSTEM, SOFTWARE)/, "registry"],
        [/^(?:Then use|Use) SRUM|^Parse SRUDB/, "srum"], [/^Collect (?:the History file|places)/, "browser"], [/with SumECmd/, "ual"], [/with J?LECmd/, "links"], [/with RBCmd/, "bin"], [/^Open (?:each|the) task file/, "tasks"], [/^Collect (?:all three files|Connections_incoming|the log and search it for USBSTOR)|^connection_trace/, "tools"]];
      function leftToDo(next, f) {
        if (!data.evidence || f.event) return next;
        const sha = (f.said || []).some((x) => /SHA-1: [0-9a-f]{40}/i.test(x.detail || "")), all = next.split(/(?<=\.) (?=[A-Z])/), told = asksOf(f).some((a) => a.answer && a.q.startsWith("Where was it set up")), left = all.filter((s) => !(told && /^Collect rclone\.conf/.test(s)) && !TAKEN.some(([rx, kinds]) => rx.test(s) && kinds.split(" ").every((k) => has[k])))
          .map((s) => (sha ? s.replace(/^Collect the file and check its hash\./, "Look up its hash, which is above. Collect the file itself if it is still there.") : s));
        return left.length ? left.join(" ") : "Trawl has already read this. Open it below, and decide whether what it says was expected on this machine.";
      }
      function waysOf(f) {
        if (!hasKit) return [];
        if (f.event) return f.event.open ? [["Read " + (f.event.n > 1 ? `all ${num(f.event.n)} records` : "the record"), f.event.open]] : [];
        const q = f.name, said = f.said || [], by = (test) => said.some(test), out = [];
        if (!q) return out;
        if (f.open) out.push(["Open this file", { path: f.open }]);
        if (f.ran) out.push(["Prefetch", { tool: "prefetch", q: f.ran.files.length && /\.pf$/i.test(q) ? q.replace(/-[0-9a-f]{8}\.pf$/i, "") : q }]);
        if (f.log) out.push(["Change journal", { tool: "journal", q }]);
        if (by((x) => x.src === "amcache")) out.push(["Amcache", { tool: "amcache", q }]);
        if (by((x) => x.learn && x.src === "registry")) out.push(["Registry", { tool: "remembered", q }]);
        if (by((x) => x.src === "logs")) out.push(["Event logs", { tool: "logs", q }]);
        if (by((x) => x.src === "srum")) out.push(["Data sent", { tool: "network", q }]);
        if (by((x) => x.src === "browser")) out.push(["Browser history", { tool: "browser", q }]);
        if (by((x) => x.src === "links")) out.push(["Shortcuts", { tool: "opened", q }]);
        if (by((x) => x.src === "tasks" || x.kind === "service" || x.kind === "autostart")) out.push(["Starts by itself", { tool: "starts", q }]);
        if (f.source === "bin") out.push(["Recycle Bin", { tool: "bin", q }]);
        return out;
      }

      // One finding, joined up: every record of it as one story in time order, whichever file it was read from.
      // The same file can be found more than once: in the file list, in the Recycle Bin, by a second rule. Its
      // story is all of them together, whichever one is open.
      function wholeOf(f) {
        if (f.event || !f.name) return f;
        const path = (x) => (x.folder + "\\" + x.name).toLowerCase(), mine = path(f), twins = data.findings.filter((x) => x !== f && !x.event && x.name && path(x) === mine);
        if (!twins.length) return f;
        const both = [f, ...twins], sign = (x) => [x.t, x.by, x.what, x.who, x.detail].join("|"), seen = new Set(), said = [];
        for (const x of both) for (const row of x.said || []) if (!seen.has(sign(row))) { seen.add(sign(row)); said.push(row); }
        const first = (k) => (both.find((x) => x[k]) || {})[k], binned = both.find((x) => x.source === "bin");
        return { ...f, said, log: first("log"), ran: first("ran"), listed: both.find((x) => !x.source), binnedAt: binned ? binned.when : "", saidMore: Math.max(...both.map((x) => x.saidMore || 0)) };
      }
      function storyOf(f, r) {
        const steps = [], add = (t, text, src, by, small, row) => { if (t || row) steps.push({ t: t || "", text, src, by, small: small || "", row }); };
        const own = f.listed || (!f.event && !["record", "journal", "bin"].includes(f.source) ? f : null), times = r.times || ["Created", "Last changed"];
        if (own) {
          add(own.created, times[0], "mft", "File list");
          if (own.born && own.born !== own.created) add(own.born, "Name written to this folder", "mft", "File list");
          if (own.modified !== own.created) add(own.modified, times[1], "mft", "File list");
          if (own.accessed && own.accessed !== own.modified && own.accessed !== own.created) add(own.accessed, "Last opened", "mft", "File list");
        }
        if (f.log) for (const [t, what, other] of f.log.events) add(t, what + (other ? (what === "Renamed" ? " from " : " to ") + other : ""), "journal", "Change journal");
        if (f.ran && f.ran.runs.length) {
          // Prefetch keeps the last eight runs: the first and last of them, and how many lie between.
          const runs = [...f.ran.runs].sort(), n = f.ran.count, last = runs.length - 1;
          if (last > 0) add(runs[0], n > runs.length ? `Ran. This is the earliest of the last ${num(runs.length)} runs, which is all Prefetch keeps` : "Ran for the first time", "prefetch", "Prefetch");
          if (last > 1) add(runs[1], `Ran ${last - 1 === 1 ? "once more" : num(last - 1) + " more times"} from here to the last run`, "prefetch", "Prefetch");
          add(runs[last], last ? `Ran for the last time. ${num(n)} times in all` : n > 1 ? `Ran. ${num(n)} times in all, and this is the only time kept` : "Ran once", "prefetch", "Prefetch");
        }
        if (f.source === "bin" || f.binnedAt) add(f.binnedAt || f.when, "Sent to the Recycle Bin", "bin", "Recycle Bin");
        for (const x of f.said || []) add(x.t, x.what + (x.who ? " \u00b7 " + x.who : ""), x.src, x.by, x.detail, x);
        return steps.map((x, i) => [x, i]).sort(([a, i], [b, j]) => (a.t && b.t ? (a.t < b.t ? -1 : a.t > b.t ? 1 : i - j) : a.t ? -1 : b.t ? 1 : i - j)).map(([x]) => x);
      }
      // The story as a list. A long one shows its start and its end, with the middle one click away. A day is
      // written once, on the first step of that day.
      function storyList(steps, it) {
        const hidden = inv.story !== it.index && steps.length > 10 ? steps.length - 8 : 0, shown = hidden ? [...steps.slice(0, 4), null, ...steps.slice(-4)] : steps;
        const told = new Set();
        const help = (x) => { const id = x.row ? (x.row.learn && LEARN[x.row.learn] ? x.row.learn : SRC_LEARN[x.row.src]) : SRC_LEARN[x.src]; if (!LEARN[id] || told.has(id)) return ""; told.add(id); return explain(id); };
        let day = "";
        return el("ol", { className: "story" }, ...shown.map((x) => {
          if (!x) { day = ""; return el("li", { className: "gap" }, el("button", { type: "button", className: "link", onclick: () => { inv.story = it.index; paintFinding(); } }, `Show the ${num(hidden)} steps in between`)); }
          const ms = x.t ? V.timeOf(x.t) : null, d = ms === null ? "" : V.dayOf(ms), whole = x.t ? clock(x.t) : "No time kept", same = !!d && d === day;
          if (d) day = d;
          return el("li", { className: within && !inSpan(within, ms) ? "out" : "" }, el("span", { className: "when" }, same ? whole.slice(V.sayTime(ms, false).length + 1) : whole),
            el("div", {}, el("span", { className: "what" }, x.text), " ", el("span", { className: "src " + x.src }, x.by), help(x), x.small ? el("small", {}, x.small) : "",
              x.row && x.row.command ? el("code", { className: "ran-as" }, x.row.command) : ""));
        }));
      }
      // What the records add up to, as large figures: how often, how much, and in how many kinds of evidence.
      function tilesOf(f, steps) {
        if (!source.evidence) return "";
        const tiles = [], said = f.said || [], sum = (k) => said.reduce((n, x) => n + (x[k] || 0), 0);
        const counted = f.ran ? f.ran.count : runsBy(said).reduce((n, [, k]) => n + k, 0);
        if (f.event && f.event.n > 1) tiles.push(["Happened", plural(f.event.n, "time"), f.first ? "first on " + clock(f.first) : ""]);
        if (counted) tiles.push(["Ran", plural(counted, "time"), f.ran ? "counted by Prefetch" : "counted by UserAssist"]);
        const sent = f.event ? f.event.sent : sum("sent"), received = f.event ? f.event.received : sum("received");
        if (f.event && f.event.host) tiles.push(["Other end", f.event.host, f.event.times > 1 ? plural(f.event.times, "request") : ""]);
        if (sent || received) tiles.push(["Sent", size(sent), f.event && f.event.src === "weblog" ? "in the web server's log" : `and received ${size(received)}, counted by SRUM`]);
        const kinds = [...new Set(steps.map((x) => x.by))];
        if (!f.event && kinds.length) tiles.push(["Seen in", `${plural(kinds.length, "kind")} of evidence`, kinds.join(", ")]);
        return tiles.length ? el("div", { className: "figures" }, ...tiles.map(([label, value, small]) => el("div", { className: "figure" }, el("span", {}, label), el("b", {}, value), small ? el("small", {}, small) : ""))) : "";
      }
      // The questions a finding raises. Each is answered from a record that was read, or left open with the
      // file that would answer it, so a person knows what to go and get.
      function asksOf(f) {
        if (!source.evidence || f.event) return [];
        const said = f.said || [], name = f.name || "", program = /\.(exe|com|scr|dll|bat|cmd|ps1|msi)$/i.test(name), fetched = program || /\.(zip|7z|rar|iso|img)$/i.test(name);
        const asks = [], ask = (q, answer, open, get) => asks.push({ q, answer, open, get });
        if (program) {
          const counts = runsBy(said), counted = counts.length ? null : said.find((x) => x.n), total = counts.reduce((n, [, k]) => n + k, 0);
          ask("How often did it run?", f.ran ? `Prefetch: ${plural(f.ran.count, "time")}.` : counts.length ? `UserAssist: ${plural(total, "time")}${counts.length > 1 ? ": " + counts.slice(0, 6).map(([who, n]) => `${num(n)} by ${who || "an account it does not name"}`).join(", ") : counts[0][0] ? ", by " + counts[0][0] : ""}.` : counted ? `${counted.by}: ${plural(counted.n, "time")}.` : "",
            has.prefetch ? "Prefetch has no file for it. Either it never ran, or its Prefetch file was deleted." : "Prefetch counts every run and keeps the last eight times.", has.prefetch ? "" : "Add the Prefetch folder");
          ask("Which account ran it?", startedBy(said),
            has.registry ? "The registry hives that were read do not name it. Check that each profile's NTUSER.DAT was collected." : "UserAssist and BAM, in the registry, name the account that started a program.", has.registry ? "" : "Add the registry hives");
          const sha = said.map((x) => /SHA-1: ([0-9a-f]{40})/i.exec(x.detail || "")).find(Boolean);
          ask("What is its hash?", sha ? `Amcache: SHA-1 ${sha[1]}. Search for it on a site such as VirusTotal: a search by hash does not send the file.` : "",
            has.amcache ? "Amcache does not list it, so its hash has to be taken from the file." : "Amcache keeps the SHA-1 of most programs Windows has seen.", has.amcache ? "" : "Add Amcache.hve");
          const starter = said.find((x) => x.kind === "service" || x.kind === "autostart" || x.kind === "task");
          if (has.registry || has.tasks) ask("Does it start by itself?", starter ? `${starter.by}: ${starter.what.charAt(0).toLowerCase() + starter.what.slice(1)}${starter.detail ? ". " + starter.detail : ""}` : `nothing in ${has.registry && has.tasks ? "the registry or the scheduled tasks" : has.registry ? "the registry" : "the scheduled tasks"} that was read starts it.`);
          const sent = said.reduce((n, x) => n + (x.sent || 0), 0), got = said.reduce((n, x) => n + (x.received || 0), 0);
          ask("How much did it send?", sent || got ? `SRUM: ${size(sent)} sent, ${size(got)} received.` : "",
            has.srum ? "SRUM has no record of it using the network." : "SRUM counts the bytes each program sent, hour by hour.", has.srum ? "" : "Add SRUDB.dat");
        }
        // What another finding of this case already answers: the settings file of a copying tool, a remote tool's own log.
        const other = (rule, test = () => true) => data.findings.find((x) => x.event && rule.test(x.rule) && test(x));
        if (/rclone/i.test(name)) {
          const set = other(/^ev-transfer-setup$/);
          ask("Where was it set up to send to?", set ? `rclone.conf: ${set.event.detail.replace(/\.$/, "")}${set.event.who ? ", in the profile of " + set.event.who : ""}.` : "",
            has.tools ? "No rclone.conf was read. Look in each profile for .config\\rclone and AppData\\Roaming\\rclone, and for a --config path in a command line." : "rclone.conf names the service and the account it copied to.", "Add rclone.conf");
        }
        const whole = (f.folder || "") + "\\" + name;
        if (/anydesk|teamviewer/i.test(whole)) {
          const tool = /anydesk/i.test(whole) ? "AnyDesk" : "TeamViewer", came = other(/^ev-remote-(?:in|files)$/, (x) => x.event.what.includes(tool));
          ask("Who connected with it, and when?", came ? `its own log: ${came.event.what.toLowerCase().replace(tool.toLowerCase(), tool)}, ${clock(came.when)}${came.event.n > 1 ? ", the last of " + num(came.event.n) : ""}.` : "",
            has.tools ? `No ${tool} log with a session was read.` : `${tool} keeps its own log of every session, with the other end's ID or address.`, `Add the ${tool} logs`);
        }
        if (fetched) {
          // A download from after the file was already here is not where it came from.
          const came = V.timeOf(f.born || (f.log && f.log.made) || ""), alike = other(/^ev-download/, (x) => x.name && alikeName(name, x.name) && (came === null || V.timeOf(x.when) === null || V.timeOf(x.when) <= came + 60e3));
          const down = said.find((x) => x.kind === "download");
          ask("Where did it come from?", down ? `${down.by}: ${down.detail}.` : alike ? `browser history has a download with a matching name: ${alike.name}, ${clock(alike.when)}. ${alike.event.detail}.` : "",
            has.browser ? "The browser history that was read has no download of this name. It may have arrived another way." : "A browser's history keeps each download with the address it came from.", has.browser ? "" : "Add the browser history");
        }
        ask("When did it arrive, and was it deleted?", f.log ? `the change journal: ${f.log.made ? "created " + clock(f.log.made) : "its name is there"}${f.log.gone ? ", deleted " + clock(f.log.gone) : ""}.` : "",
          has.journal ? "The journal that was read does not go back far enough to have this name." : (data.unread || []).includes("journal") ? "This collection has a change journal, but Trawl could not read it. Evidence says why." : "The change journal has the minute a name was created, renamed and deleted.", has.journal || (data.unread || []).includes("journal") ? "" : "Add the change journal");
        return asks;
      }
      // What a record says besides its times.
      function extrasOf(f) {
        const out = [], note = (...parts) => out.push(el("p", { className: "small" }, ...parts));
        if (f.ran) {
          const from = f.ran.files.map((x) => x.path).filter(Boolean)[0];
          if (f.ran.files.length > 1) note(`Its runs are counted in ${num(f.ran.files.length)} Prefetch files.`);
          if (from) note("Prefetch says it ran from ", el("code", {}, from), ".");
          if (f.ran.outside.length) note("Loaded as it started, from outside Windows: ", ...f.ran.outside.flatMap((x, i) => [i ? ", " : "", el("code", {}, x)]), f.ran.more ? ` and ${num(f.ran.more)} more.` : ".");
        }
        if (f.log && f.log.n > f.log.events.length) note(`The journal has ${num(f.log.n)} records of this name. These are the first eight and the newest eight.`);
        if (f.log && !f.log.known && f.source !== "journal") note("The journal's records are matched on the name alone: without a $MFT read with it, the journal does not say which folder each was in.");
        if (f.log && !f.log.known && f.log.places > 1) note(`The journal has this name in ${num(f.log.places)} folders it cannot name.`);
        if (f.saidMore) note(`${num(f.saidMore)} more records name it and are not listed.`);
        return out;
      }

      // "Check this yourself": where each thing on the card was read, and how to look at it by hand. Closed until
      // asked for, so it prompts without nagging.
      function yourself(f, r) {
        const ids = [], add = (id) => { if (id && LEARN[id] && !ids.includes(id)) ids.push(id); };
        add(learnOf(r));
        if (f.ran) add("prefetch");
        if (f.log) add("journal");
        for (const x of f.said || []) add(x.learn && LEARN[x.learn] ? x.learn : SRC_LEARN[x.src]);
        if (f.event) add(SRC_LEARN[f.event.src]);
        if (f.source === "bin") add("bin");
        if (!f.source) add("mft");
        if (!ids.length) return "";
        const read = [...new Set([f.event && f.event.from, ...(f.said || []).map((x) => x.from)].filter(Boolean))].slice(0, 6);
        return el("details", { className: "self" }, el("summary", {}, "Check this yourself"),
          read.length ? el("p", {}, "Trawl read this in: ", ...read.flatMap((x, i) => [i ? "; " : "", el("code", {}, x)]), ".") : "",
          el("ul", {}, ...ids.slice(0, 5).map((id) => el("li", {}, el("b", {}, LEARN[id].name + ". "), LEARN[id].look, el("small", {}, LEARN[id].where),
            LEARN[id].more && LEARN[id].more.length ? el("small", { className: "more-links" }, ...readMore(LEARN[id])) : ""))));
      }

      async function fetchNear() {
        const key = nearKey(), wanted = wantedKinds();
        if (asked === key) return;
        asked = key;
        try {
          const got = wanted.length ? await source.events({ from: Math.floor(inView[0] / 1000), to: Math.ceil(inView[1] / 1000), q: inv.q, sources: wanted, limit: 300 }) : { rows: [], total: 0 };
          if (mine !== turn || key !== nearKey()) return;
          seen = { key, ...got };
          paintNear();
        } catch (e) { asked = ""; }
      }
      function paintNear() {
        const q = inv.q.toLowerCase(), extra = kinds.length > 0 && close();
        const found = close() ? items.filter((it) => onShow(it) && it.t !== null && it.t >= inView[0] && it.t <= inView[1] && (!q || label(it).toLowerCase().includes(q))) : [];
        near.hidden = !found.length && !extra;
        if (near.hidden) return;
        if (extra && seen.key !== nearKey()) fetchNear();
        const rows = extra && seen.key === nearKey() ? seen.rows : [], total = found.length + (extra && seen.key === nearKey() ? seen.total : 0);
        const most = 200, WEEK = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
        // Three columns that line up down the list: the time, where it comes from, and what happened.
        const when = (t, stamp) => (stamp.length >= 19 ? stamp.slice(11, 19) : V.sayTime(t).slice(-5));
        const lines = [...found.slice(0, most).map((it) => [it.t, 0, el("li", { className: "found" + (it.index === inv.picked ? " now" : "") },
          el("button", { type: "button", onclick: () => choose(it.index) }, el("span", { className: "when" }, when(it.t, it.run || (V.timeOf(it.f.when) === it.t ? it.f.when : new Date(it.t).toISOString()))), el("span", { className: "src finding" }, el("i", { className: "dot q" + it.q }), "Finding"),
            el("span", { className: "what" }, el("b", {}, label(it)), it.run ? el("span", { className: "gone-tag" }, "Ran") : it.f.gone ? el("span", { className: "gone-tag" }, "Deleted") : ""), el("small", {}, it.rule.title)))]),
        ...rows.map((r) => { const t = V.timeOf(r.t), tool = hasKit && (r.tool || { journal: "journal", prefetch: "prefetch", bin: "bin" }[r.source]), at_ = Math.floor(t / 1000);
          return [t, 1, el("li", { className: "event" }, el(tool ? "button" : "div", tool ? { type: "button", title: "Open it in the Toolkit", onclick: () => openTool(tool === "network" || tool === "starts" || tool === "prefetch" ? { tool, q: r.name } : { tool, q: r.name, from: at_, to: at_ }) } : {}, el("span", { className: "when" }, when(t, r.t)), el("span", { className: "src " + r.source }, SOURCES[r.source]),
          el("span", { className: "what" }, r.what + " ", r.name ? el("b", {}, r.name) : "", r.other ? " (was " + r.other + ")" : "", r.count > 1 ? ` (${num(r.count)} runs in all)` : ""),
          el("small", { className: r.name ? "path" : "" }, [r.name ? (r.known ? r.folder || "The top of the drive" : "Folder not known") : "", r.who, r.detail].filter(Boolean).join(" · "))))]; })];
        lines.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
        // A heading where the day changes, so a time never needs its date beside it.
        const listed = [];
        let day = "";
        for (const l of lines) {
          const mine = V.dayOf(l[0]);
          if (mine !== day) { day = mine; listed.push(el("li", { className: "day" }, WEEK[new Date(l[0]).getUTCDay()] + " " + V.sayTime(l[0], false))); }
          listed.push(l[2]);
        }
        nearTitle.textContent = `In view, in the order it happened (${num(total)})`;
        nearRows.replaceChildren(el("ol", {}, ...listed),
          total > lines.length ? el("p", { className: "small" }, `The first ${num(lines.length)} are listed. Zoom in, or filter by name, for the rest.`) : "",
          extra && has.srum && inv.near !== "findings" && !inv.from.size ? el("p", { className: "small" }, "SRUM's hourly counts are left out of this list. Press SRUM above to see them.") : "",
          !lines.length ? el("p", { className: "small" }, extra && seen.key !== nearKey() ? "Reading." : "Nothing here matches.") : "");
      }

      // The findings that look ordinary, each kind with the reason, folded away but never hidden without a word.
      function calmList() {
        const by = new Map();
        items.forEach((it, i) => { if (!it.f.calm || it.run) return; const key = it.rule.id + "|" + it.f.calm; if (!by.has(key)) by.set(key, { it, i, n: 0 }); by.get(key).n++; });
        return el("details", { className: "absent" }, el("summary", {}, `Looks ordinary (${num(files(items.filter((it) => it.f.calm)))})`), el("p", { className: "small" }, "Left out of the time line because each has an everyday explanation. Press one to see it."),
          el("ul", { className: "calm-list" }, ...[...by.values()].map((g) => el("li", {}, el("button", { type: "button", className: "link", onclick: () => { inv.calm = true; inv.picked = g.i; refilter(); choose(g.i, true); } }, g.it.rule.title + (g.n > 1 ? ` (${num(g.n)})` : "")), el("small", {}, g.it.f.calm)))));
      }
      function whyLine(f) {
        const line = el("small", {}, noteText(f));
        line.dataset.why = f.key;
        return line;
      }
      // What was marked relevant, each with its note. One from outside the chosen dates is listed too, and opening it
      // goes back to all dates.
      function relevantList() {
        const mine = data.findings.filter(isRelevant).sort((a, b) => (a.when < b.when ? -1 : a.when > b.when ? 1 : 0)), rules = new Map(data.catalogue.rules.map((r) => [r.id, r]));
        const open = (f) => { const i = items.findIndex((it) => it.f === f && !it.run); inv.from.clear(); if (i < 0) return setDates(null, "", f); inv.picked = i; refilter(); choose(i, true); };
        const rows = mine.slice(0, 200).map((f) => el("li", {}, el("button", { type: "button", className: "link", onclick: () => open(f) }, rules.get(f.rule).title + (label({ f }) ? ": " + label({ f }) : "")),
          el("small", {}, clock(f.when) || "No date", items.some((it) => it.f === f) ? "" : ", outside the chosen dates"), whyLine(f), el("button", { type: "button", className: "link back", ariaLabel: "Take the mark off: " + rules.get(f.rule).title, onclick: () => setMark(f, "") }, "Take the mark off")));
        return el("details", { className: "absent kept-list", open: inv.relevantOpen !== false, ontoggle: (e) => { inv.relevantOpen = e.target.open; } }, el("summary", {}, `Relevant (${num(mine.length)})`),
          el("ul", { className: "calm-list" }, ...rows), mine.length > rows.length ? el("p", { className: "small" }, `And ${num(mine.length - rows.length)} more. Press Relevant above to see them all.`) : "");
      }
      // What was set aside by hand, each with its reason and a way back.
      function asideList() {
        const mine = items.filter((it) => isAside(it.f) && !it.run), rows = mine.slice(0, 200).map((it) => el("li", {}, el("button", { type: "button", className: "link", onclick: () => { inv.aside = true; if (it.f.calm) inv.calm = true; inv.from.clear(); inv.picked = it.index; refilter(); choose(it.index, true); } }, it.rule.title + (label(it) ? ": " + label(it) : "")),
          whyLine(it.f), el("button", { type: "button", className: "link back", ariaLabel: "Put back: " + it.rule.title, onclick: () => setMark(it.f, "") }, "Put back")));
        return el("details", { className: "absent", open: inv.asideOpen, ontoggle: (e) => { inv.asideOpen = e.target.open; } }, el("summary", {}, `Not relevant (${num(mine.length)})`), el("p", { className: "small" }, "You set these aside. " + (report ? "The report lists them apart from the others." : "They stay set aside for this listing until they are put back.")),
          el("ul", { className: "calm-list" }, ...rows), mine.length > rows.length ? el("p", { className: "small" }, `And ${num(mine.length - rows.length)} more. Press Not relevant above to see them all.`) : "");
      }
      function paintList() {
        const all = [...groups.values()], latest = (g) => items[g.at[g.at.length - 1]].t || 0;
        all.sort((a, b) => b.rule.weight - a.rule.weight || latest(b) - latest(a));
        const done = all.filter((g) => data.checked[g.rule.id]).length, bar = el("i", { className: "fill" }), now = items[inv.picked]?.rule.id;
        bar.style.width = (all.length ? done / all.length * 100 : 0) + "%";
        const row = (g) => {
          const box = el("input", { type: "checkbox", checked: !!data.checked[g.rule.id], ariaLabel: "Checked: " + g.rule.title, onchange: () => setCheck(g.rule, box.checked) });
          const last = items[g.at[g.at.length - 1]], files = sum(g.at.map((i) => (items[i].run ? 0 : items[i].f.files)));
          const item = el("li", { className: (data.checked[g.rule.id] ? "done" : "") + (g.rule.id === now ? " now" : "") }, box,
            el("button", { type: "button", onclick: () => choose(g.at[g.at.length - 1], true) }, el("i", { className: "dot q" + g.q }), el("span", {}, g.rule.title),
              el("small", {}, (files > 1 ? plural(files, "file") + ". " : "") + (last.t === null ? "No date" : "Latest " + V.sayTime(last.t)))));
          return item;
        };
        // What it looked for and did not find, for the systems this listing seems to hold.
        const ruleOf = new Map(data.catalogue.rules.map((r) => [r.id, r])), seen = new Set([...known].map((id) => ruleOf.get(id).system).filter(Boolean));
        const absent = data.catalogue.rules.filter((r) => !known.has(r.id) && (!r.system || !seen.size || seen.has(r.system)));
        const expected = absent.filter((r) => r.expect && seen.has(r.system) && [...known].some((id) => ruleOf.get(id).expect));
        list.replaceChildren(el("h3", {}, "Checklist"), el("p", { className: "small" }, `${num(done)} of ${num(all.length)} checked`), el("span", { className: "track" }, bar),
          review ? el("p", { className: "review-links small" }, el("button", { type: "button", className: "link", title: "One small file with your ticks, marks, notes and dates", onclick: review.save }, "Save review"), " ",
            el("button", { type: "button", className: "link", title: "Put back a review you or a colleague saved", onclick: review.load }, "Load review")) : "",
          data.findings.some(isRelevant) ? relevantList() : "",
          ...[3, 2, 1].flatMap((w) => { const mine = all.filter((g) => g.rule.weight === w); return mine.length ? [el("h4", {}, WEIGHTS[w]), el("ul", {}, ...mine.map(row))] : []; }),
          items.some((it) => isAside(it.f) && !it.run) ? asideList() : "",
          !inv.calm && items.some((it) => it.f.calm) ? calmList() : "",
          expected.length ? el("p", { className: "notice small" }, "Usually on a system drive but not in this listing: " + expected.map((r) => r.title).join(", ") + ". They may have been removed, or the listing may not cover their folders.") : "",
          absent.length ? el("details", { className: "absent" }, el("summary", {}, `Looked for and not found (${num(absent.length)})`),
            el("p", { className: "small" }, data.partial ? "This listing is only part of the drive, so this says little." : "Not finding a name does not prove it was never there: files are renamed and deleted."),
            ...questions.flatMap((q) => { const mine = absent.filter((r) => r.question === q.id); return mine.length ? [el("h4", {}, q.title), el("ul", {}, ...mine.map((r) => el("li", {}, r.title)))] : []; })) : "");
      }
      paintPicker();
      paintDates();
      paintFinding();
      paintList();
      chart.pick(inv.picked, false);
    }

    // ------------------------------------------------------------- toolkit

    // toolkit.js draws the page. It is handed the same node back each time, so the search box keeps the keyboard.
    let kit = null;
    const openTool = (tk) => go({ place: "toolkit", folder: at().folder, tk });
    function toolkitPage() {
      const was = kit;
      kit = window.Toolkit.page({ node: kit, V, source, state: at().tk || {}, explain, say,
        go: (tk, replace) => go({ place: "toolkit", folder: at().folder, tk }, replace),
        findFile: ({ name }) => find({ q: name }, 0),
        showTime: (t) => { inv.view = "time"; inv.jump = t * 1000; go({ place: "investigate", folder: at().folder }); } });
      if (kit !== was || main.firstChild !== kit || main.childNodes.length > 1) main.replaceChildren(kit);
    }

    // ------------------------------------------------------------ evidence

    // What a collection held besides its file list: what was read, what is known but not read yet, and what
    // would add more. The first three are read by the website; the rest are named so nobody has to guess.
    // Each kind: the question it answers, what it is called, where it lives, and what it adds.
    const EVIDENCE = [
      ["journal", "What changed, and what was deleted", "Change journal", "C:\\$Extend\\$J", "Every file created, renamed or deleted over the last days or weeks, with the time. It still has the names of files that are gone from the drive."],
      ["prefetch", "Programs that ran, and when", "Prefetch", "C:\\Windows\\Prefetch", "Which programs ran, how many times, and the last eight times each one ran."],
      ["bin", "What was sent to the Recycle Bin", "Recycle Bin records", "the $I files in C:\\$Recycle.Bin", "What was deleted, when, how big it was and where it had been."],
      ["registry", "Settings, devices and things set to start", "Registry hives", "C:\\Windows\\System32\\config, and NTUSER.DAT and UsrClass.dat in each profile", "USB drives, programs set to start by themselves, which account ran what, Remote Desktop use and the folders someone browsed."],
      ["srum", "How much data each program sent", "SRUM", "C:\\Windows\\System32\\sru\\SRUDB.dat", "How much data each program sent and received, hour by hour, for the last month or two."],
      ["ual", "Who reached this server, and from where", "User Access Logging", "C:\\Windows\\System32\\LogFiles\\Sum, on Windows Server only", "Each account and address that used the server's roles, with the first day, the last day and a count, kept for up to two years."],
      ["logs", "Sign-ins, services and cleared logs", "Event logs", "C:\\Windows\\System32\\winevt\\Logs", "Who signed in and from where, new services, tasks and accounts, PowerShell scripts, and logs being cleared."],
      ["links", "Files and drives that were opened", "Shortcuts and jump lists", "Recent, in each profile", "Which files, folders and drives were opened, including ones on USB drives and network shares."],
      ["tasks", "What is set to run by itself", "Scheduled tasks", "C:\\Windows\\System32\\Tasks", "What is set to run by itself, the command it runs and who set it up."],
      ["history", "Commands that were typed", "PowerShell history", "ConsoleHost_history.txt, in each profile", "The commands each account typed into PowerShell."],
      ["browser", "What was downloaded and searched for", "Browser history", "the History file in each Chrome or Edge profile, and places.sqlite for Firefox", "What was downloaded and from where, the pages visited and what was searched for."],
      ["weblog", "Who asked this website for what", "Web server logs", "C:\\inetpub\\logs\\LogFiles for IIS, and the logs folder of Apache, nginx or Tomcat", "Every page asked for, from which address and when. Break-ins through a website, web shells and password guessing show here."],
      ["live", "What was running when it was collected", "The machine as it was", "the Live folder, which Trawl's own collector writes", "Programs, connections, services and signed-in accounts at the moment of collection."],
      ["tools", "Remote control sessions, and where copies went", "Remote tool logs and settings", "AnyDesk and TeamViewer logs, rclone.conf, setupapi.dev.log, saved .rdp files and SSH keys", "Remote control sessions, where a copying tool was set up to send to, and USB drives being set up."],
    ];
    const EVIDENCE_LEARN = { history: "powershell", tools: "remote-tools", live: "collection" };
    // The tool that opens each kind.
    const EVIDENCE_TOOL = { journal: "journal", prefetch: "prefetch", bin: "bin", registry: "remembered", srum: "network", logs: "logs", links: "opened", tasks: "starts", history: "lists", browser: "browser", tools: "remote", weblog: "web", live: "live" };
    // The items of the collector's own list (collector/targets.json) behind each kind.
    const LOOKED = { journal: ["journal"], prefetch: ["prefetch"], bin: ["recycle-bin"], registry: ["registry-system", "registry-users"], srum: ["srum"], ual: ["user-access"], logs: ["event-logs"], links: ["recent", "startup"], tasks: ["task-files"], history: ["powershell-history"], browser: ["chromium-history", "firefox-history"],
      weblog: ["iis-logs", "http-errors", "apache-logs", "nginx-logs", "tomcat-logs", "exchange-logs"] };
    const COLLECTOR = "https://github.com/dandwhelan/trawlpiicheck/tree/main/collector";
    // What the collector found still set to run, for someone to look at before anything else.
    // The collector's words for turning something off are shown only when they are one of its own sentences with a plain
    // name in it. A collection can come from anywhere, and somebody may paste this into a command line.
    const OFF = (window.TRAWL_OFF || []).map((text) => new RegExp("^" + text.trim().split(/(\{\w+\})/).map((part) => (/^\{\w+\}$/.test(part) ? "[^\"'`$%&|<>^!;\\r\\n]{1,400}" : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+"))).join("") + "$"));
    function stillRunning(still) {
      if (!still) return [];
      const isOff = (text) => OFF.some((rx) => rx.test(text));
      const entries = (n, word = "") => `${num(n)} ${word}${n === 1 ? "entry" : "entries"}`;
      const item = (r) => el("li", { className: r.rank }, el("div", {}, el("b", {}, r.name || r.runs), el("small", {}, [r.kind, r.who, r.t ? "set up " + (V.timeOf(r.t) ? V.sayTime(V.timeOf(r.t)) : r.t) : "", r.running && !/^(?:no|false|0)$/i.test(r.running) ? "running" : ""].filter(Boolean).join(" \u00b7 "))),
        el("div", {}, el("span", {}, r.why), el("code", {}, r.runs || r.where), r.off ? el("details", {}, el("summary", {}, "How to turn it off"), el("p", {}, isOff(r.off) ? `Check with whoever looks after the machine first, and keep the collection. Then, on that machine${/\.exe/.test(r.off) ? ", as an administrator" : ""}:` : "Check with whoever looks after the machine first, and keep the collection. What this collection says to do is not one of the collector's own instructions, so it is not shown here."),
          isOff(r.off) ? el(/\.exe/.test(r.off) ? "code" : "p", {}, r.off) : "") : ""));
      const part = (rank, title) => { const mine = still.rows.filter((r) => r.rank === rank); return mine.length ? [el("h4", {}, title), el("ul", {}, ...mine.slice(0, 5).map(item)), mine.length > 5 ? el("details", { className: "rest" }, el("summary", {}, `Show ${num(mine.length - 5)} more`), el("ul", {}, ...mine.slice(5).map(item))) : ""] : []; };
      return [el("section", { className: "ev still" }, el("h3", {}, "Still set to run on this machine", explain("autostart")),
        el("p", {}, still.rows.length ? `The collector checked everything that starts by itself, and these stood out. ${entries(still.ordinary, "ordinary ")} ${still.ordinary === 1 ? "is" : "are"} in the full list too.` : `The collector checked ${entries(still.ordinary)} and none stood out. That is not proof the machine is clean.`),
        ...part("first", "Look at first"), ...part("look", "Worth a look"),
        still.more > 0 ? el("p", {}, `${num(still.more)} more stood out than fit here. They are in the full list.`) : "",
        hasKit ? el("button", { type: "button", className: "link", onclick: () => openTool({ path: still.path }) }, "Open the full list") : "")];
    }
    // Everything the collector picks up, from its own list, with what came of each where a collection says.
    function pickedUp(own) {
      const targets = window.TRAWL_TARGETS;
      if (!targets) return "";
      const by = new Map(((own && own.looked) || []).map((x) => [x.id, x])), items = targets.reduce((n, g) => n + g.items.length, 0);
      const came = (x) => (!x ? "" : x.skipped ? "Not asked for" : x.copied ? `${plural(x.copied, "file")}, ${size(x.bytes)}` : x.unreadable ? "Could not look" : x.found ? `${num(x.found)} seen, not copied` : "None there");
      return el("section", { className: "ev picks" }, el("h3", {}, "Everything the collector picks up"),
        el("p", {}, `${num(items)} kinds of record, in ${num(targets.length)} groups. It never takes documents, saved passwords, cookies or keys.${by.size ? " Beside each is what it found on this machine." : ""}`),
        el("div", { className: "picks-groups" }, ...targets.map((g) => el("details", {}, el("summary", {}, el("b", {}, g.name), " ", el("small", {}, g.question)),
          el("ul", {}, ...g.items.map((i) => el("li", {}, el("div", {}, el("b", {}, i.name), i.server ? el("small", {}, "Servers only") : "", i.switch ? el("small", {}, "Only with " + i.switch) : i.tools === "script" ? el("small", {}, "PowerShell script only") : i.tools === "program" ? el("small", {}, "Program only") : ""),
            el("div", {}, el("span", {}, i.why), el("details", {}, el("summary", {}, plural(i.where.length, "place")), ...i.where.map((w) => el("code", {}, w)))), el("span", { className: "came" }, came(by.get(i.id))))))))));
    }
    async function evidencePage(mine) {
      const data = await source.evidence();
      if (mine !== turn) return;
      const top = el("div", { className: "results-top" }, el("h2", {}, "Evidence"), el("button", { type: "button", onclick: () => openFolder(at().folder) }, icon("close"), "Back to Triage"));
      const kind = (k) => (data.ready && data.kinds[k]) || { files: 0, read: 0 }, readable = new Set(["journal", "prefetch", "bin", ...Object.keys((data.ready && data.readers) || {}).filter((k) => data.readers[k])]);
      const more = (data.ready && data.more) || { files: [], machine: [], lists: [] };
      // What one of the other readers read: how many files, and each one's own line for whoever wants it.
      const filesOf = (k) => {
        const mine = more.files.filter((f) => f.kind === k), n = kind(k).files, shown = mine.slice(0, 12), records = mine.reduce((sum, f) => sum + (f.records || 0), 0), onLine = mine.reduce((sum, f) => sum + (f.events || 0), 0);
        return el("span", {}, `${num(mine.length)} of ${plural(n, "file")} read${records ? ", " + plural(records, "record") : ""}${onLine ? `, ${num(onLine)} on the time line` : ""}.${k === "logs" && n > mine.length ? " The others are logs Trawl does not look in." : ""}`,
          el("details", { className: "ev-each" }, el("summary", {}, "Each file"),
            el("ul", { className: "ev-files" }, ...shown.map((f) => el("li", {}, el("b", {}, f.name.replace(/%4/g, "/")), ` ${f.what !== f.name ? f.what + ". " : ""}${f.records ? plural(f.records, "record") : ""}${f.from && f.to ? `, from ${V.sayTime(V.timeOf(f.from))} to ${V.sayTime(V.timeOf(f.to))}` : ""}${f.events ? `; ${num(f.events)} put on the time line` : ""}.`,
              ...f.notes.map((note) => el("small", {}, note))))),
            mine.length > shown.length ? el("small", {}, `And ${num(mine.length - shown.length)} more.`) : ""));
      };
      const j = data.ready && data.journal;
      const detail = {
        journal: () => (j ? `${num(j.kept)} changes, from ${V.sayTime(V.timeOf(j.first))} to ${V.sayTime(V.timeOf(j.last))} UTC.${j.dropped ? ` The journal had ${num(j.dropped)} older ones, which are counted on the time line's strip but not listed: the browser holds the newest ${num(j.kept)}.` : ""}${j.paths ? "" : " Without a $MFT read with it, the journal has names but not the folders they were in."}` : ""),
        prefetch: () => `${plural(data.prefetch.programs, "program")}, ${plural(data.prefetch.runs, "run time")}.`,
        bin: () => `${plural(data.bin.records, "record")}.`,
        live: () => `${plural(kind("live").read, "table")}. The Toolkit opens each one.`,
      };
      // One row for each kind: the question it answers, what was found, and whether it was read.
      const row = (state, question, title, words, small, learn, tool) => el("li", { className: state },
        el("div", { className: "ev-q" }, el("b", {}, question, learn ? explain(learn) : ""), el("small", {}, title)),
        el("div", { className: "ev-a" }, el("span", {}, words), small ? el("small", {}, small) : ""),
        el("div", { className: "ev-end" }, el("span", { className: "ev-pill" }, state === "read" ? "Read" : state === "waiting" ? "Not read" : state === "none" ? "None to collect" : "Not here"),
          tool && hasKit ? el("button", { type: "button", className: "link", onclick: () => openTool({ tool }) }, "Open") : ""));
      // Why a kind is not here, when that can be told: this Windows does not keep it, the collector looked and found
      // none, or the drive's own file list has none. Otherwise, how many the drive has that were not collected.
      const whyNot = (k) => {
        if (!data.ready) return null;
        const windows = data.windows || "", own = data.collector, looked = own ? own.looked.filter((x) => (LOOKED[k] || []).includes(x.id)) : [], there = data.drive && data.drive[k];
        if (k === "ual" && windows && !/server/i.test(windows)) return { none: true, words: `Only Windows Server keeps this, and this machine has ${windows}.` };
        if (there && there.n) return { none: false, words: `The drive has ${plural(there.n, "file")} of this kind that ${there.n === 1 ? "was" : "were"} not collected, such as ${there.first}.` };
        if (looked.length && looked.every((x) => !x.found && !x.unreadable && !x.skipped)) return { none: true, words: k === "bin" ? "The collector looked, and the Recycle Bin was empty." : "The collector looked, and there were none on this machine." };
        if (looked.some((x) => x.unreadable)) return { none: false, words: "The collector could not look in every place this is kept. Run it as an administrator." };
        if (looked.length && looked.every((x) => x.skipped)) return { none: false, words: `The collector was not asked for this: ${looked[0].skipped}.` };
        if (there) return { none: true, words: k === "bin" ? "The Recycle Bin was empty: the file list has no deleted-file records in it." : "There are none on this drive: the file list has no such files." };
        return null;
      };
      const read = [], waiting = [], absent = [], none = [];
      if (data.ready) read.push(row(data.index ? "read" : "absent", "Every file on the drive", "File list ($MFT)", data.index ? `${data.index}. The files and folders in Triage come from this.` : "There is no $MFT in this collection, so Triage lists only the files that were collected.", "", "mft"));
      for (const [k, question, title, where, adds] of EVIDENCE) {
        const n = kind(k).files, got = kind(k).read;
        const learn = EVIDENCE_LEARN[k] || k;
        const why = n ? null : whyNot(k);
        if (readable.has(k) && got) read.push(row("read", question, title, detail[k] ? detail[k]() : filesOf(k), "", learn, EVIDENCE_TOOL[k]));
        else if (n && !readable.has(k)) waiting.push(row("waiting", question, title, `${plural(n, "file")}. Investigate lists them by name, but Trawl does not read inside them here.`, adds, learn));
        else if (n) waiting.push(row("waiting", question, title, `${plural(n, "file")}, none of them one Trawl could read.`, adds, learn));
        else if (why && why.none) none.push(row("none", question, title, why.words, "", learn));
        else absent.push(row("absent", question, title, why ? why.words : `Where to find it: ${where}.`, why ? `Where to find it: ${where}.` : adds, learn));
      }
      // How much is on the time line, and the way to it.
      const onLine = data.ready ? (j ? j.kept : 0) + (data.prefetch ? data.prefetch.runs : 0) + (data.bin ? data.bin.records : 0) + more.files.reduce((sum, f) => sum + (f.events || 0), 0) : 0;
      const now = data.ready ? el("div", { className: "ev-now" }, el("small", {}, "On the time line now"), el("b", {}, num(onLine)), el("span", {}, `${onLine === 1 ? "record" : "records"} from ${plural(read.filter((li) => li.className === "read").length, "kind")} of evidence, beside the file list's own times.`),
        el("button", { type: "button", onclick: () => go({ place: "investigate", folder: at().folder }) }, icon("pulse"), "Open Investigate")) : "";
      const add = source.addEvidence ? el("button", { type: "button", className: "main-button", onclick: () => source.addEvidence() }, "Add files") : "";
      main.replaceChildren(top, el("div", { className: "ev-layout" },
        el("div", { className: "ev-main" },
          el("p", {}, data.ready ? `This collection has ${plural(data.files, "file")}. Each kind of record answers a different question. Trawl reads them inside this tab and puts what they say on one time line.`
            : "This is a file list by itself. Open it together with the files below and Trawl reads those too, and puts what they say on one time line."),
          ...stillRunning(data.collector && data.collector.still),
          el("section", { className: "ev kinds" }, el("h3", {}, data.ready ? "In this collection" : "What a collection adds", explain("collection")), el("ul", {}, ...read, ...waiting, ...absent, ...none)),
          more.machine.length ? el("section", { className: "ev machine" }, el("h3", {}, "This machine", explain("registry")),
            el("dl", {}, ...more.machine.slice(0, 60).flatMap((m) => [el("dt", {}, m.label), el("dd", {}, m.value, m.from ? el("small", {}, m.from) : "")]))) : "",
          more.lists.length ? el("section", { className: "ev typed" }, el("h3", {}, "Lists worth reading", explain("mru")),
            el("p", {}, "Lists that Windows and the programs on it keep: what was typed, opened, searched for, saved or allowed in. Most have a time for the list as a whole only: when it last changed."),
            ...more.lists.slice(0, 80).map((l) => el("details", {}, el("summary", {}, el("b", {}, l.title), [l.who, l.t ? "last changed " + V.sayTime(V.timeOf(l.t)) : "", plural(l.rows.length, "line")].filter(Boolean).join(" · "),
              l.rows.some((row) => row.note) ? el("span", { className: "gone-tag" }, "Worth reading") : ""),
            el("ol", {}, ...l.rows.map((row) => el("li", { className: row.note ? "marked" : "" }, el("code", {}, row.text), row.note ? el("small", {}, row.note) : ""))), l.from ? el("small", {}, "Read in " + l.from) : ""))) : "",
          data.ready && data.failed.length ? el("section", { className: "ev failed" }, el("h3", {}, "Could not be read"), el("ul", {}, ...data.failed.map((x) => el("li", {}, el("b", {}, x.path), el("span", {}, x.why))))) : ""),
        el("aside", { className: "ev-side" },
          now,
          add ? el("section", {}, el("h3", {}, "Add more"),
            el("p", {}, `${absent.length || waiting.length ? 'Drop in whatever is marked "Not here" and it is read with what is open now.' : "Every kind Trawl reads is here. More of the same can still be added, such as another profile's files."} Loose files work: the change journal is a file called $J${readable.has("registry") ? ", Prefetch files end in .pf, and the registry hives are SYSTEM, SOFTWARE and NTUSER.DAT" : " and Prefetch files end in .pf"}.`), add) : "",
          el("section", {}, el("h3", {}, data.ready ? "Collecting another machine?" : "No collection yet?"),
            el("p", {}, "Run the Trawl collector on the machine as an administrator. It copies these records into one zip and changes nothing else on purpose. Read its page first: it says what it leaves behind."),
            el("a", { className: "ev-link", href: COLLECTOR, target: "_blank", rel: "noopener noreferrer" }, "Get the collector"),
            el("p", { className: "small" }, "Already use KAPE, CyLR or Velociraptor? Drop their zip as it is.")),
          el("p", { className: "small" }, "These files are records Windows keeps about the machine. Trawl still does not open any document, and it never reads the SECURITY hive or password hashes."))), pickedUp(data.collector));
    }

    // ------------------------------------------------------------ report

    // The case report, shown as the page it will be, beside everything else there is to take away.
    async function reportPage(mine) {
      const top = el("div", { className: "results-top" }, el("h2", {}, "Report"), el("button", { type: "button", onclick: () => openFolder(at().folder) }, icon("close"), "Back to Triage"));
      const sheet = el("div", { className: "report-sheet" });
      const item = ([title, format, words, run], i) => el("li", {}, el("div", {}, el("b", {}, title), el("small", {}, format), el("span", {}, words)),
        el("button", { type: "button", className: i ? "" : "main-button", onclick: run }, "Download"));
      main.replaceChildren(top, el("div", { className: "ev-layout report-layout" },
        el("div", { className: "ev-main" }, el("p", { className: "report-eyebrow" }, "Report preview"), sheet),
        el("aside", { className: "ev-side" },
          el("section", { className: "takeaway" }, el("h3", {}, "Download the case"), el("p", {}, "Made in this browser. Each file opens without Trawl."), el("ul", {}, ...report.items.map(item))),
          review ? el("section", { className: "takeaway" }, el("h3", {}, "Save your review"), el("p", {}, "Your ticks, marks, notes and dates in one small file. Load it with the same collection to carry on, on this computer or another."),
            el("div", { className: "review-buttons" }, el("button", { type: "button", onclick: review.save }, "Save review"), el("button", { type: "button", onclick: review.load }, "Load review"))) : "",
          el("section", { className: "plain" }, el("h3", {}, "Treat these like the evidence"), el("p", {}, "They hold file names, account names and times from the machine. Nothing is sent anywhere unless you send it.")),
          el("p", { className: "small" }, "Tick findings as checked in Investigate and the report says so beside each one."))));
      try {
        const html = await (await report.preview()).text();
        if (mine !== turn) return;
        // The report is a page of its own. Its styles are kept to this box, with its body's rules put on the box.
        // Only its body is parsed: a style element in parsed text is one this page's policy turns away.
        const style = /<style>([\s\S]*?)<\/style>/.exec(html), from = html.indexOf("<body>"), css = new CSSStyleSheet();
        const doc = new DOMParser().parseFromString(from < 0 ? "" : html.slice(from + 6), "text/html");
        css.replaceSync((style ? style[1] : "").replace(/(^|\})\s*body\s*\{/g, "$1:host{"));
        const inside = sheet.attachShadow({ mode: "open" });
        inside.adoptedStyleSheets = [css];
        inside.append(...doc.body.childNodes);
      } catch (e) { if (mine === turn) sheet.replaceChildren(el("p", { className: "notice" }, String((e && e.message) || e))); }
    }

    // What counts as High, Medium and Low: every rule, by section and level.
    const openIndex = () => go({ place: "index", folder: at().folder });
    const plain = (s) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
    async function labelIndex(mine) {
      const { rows, countries, on, note } = await source.index();
      if (mine !== turn) return;
      const now = at(), names = new Map(countries), order = ["", ...names.keys()];
      const state = (code) => names.get(code) + (on.includes(code) ? "" : " (off)");
      // "Germany: payslips and tax" reads as "Payslips and tax" beside a tag that says Germany.
      const title = (r) => {
        const start = names.get(r.region) + ": ";
        return r.label.startsWith(start) ? r.label.charAt(start.length).toUpperCase() + r.label.slice(start.length + 1) : r.label;
      };
      const words = (r) => {
        const no = r.keywords.filter((k) => k.startsWith("-")).map((k) => k.slice(1));
        return r.keywords.filter((k) => !k.startsWith("-")).join(", ") + (no.length ? ". But not: " + no.join(", ") : "");
      };
      const all = rows.map((r) => ({ ...r, about: r.note || words(r) }))
        .map((r) => ({ ...r, text: plain([r.label, r.category, names.get(r.region) || "", r.about].join(" ")) }))
        .sort((a, b) => order.indexOf(a.region) - order.indexOf(b.region) || a.label.localeCompare(b.label));
      const country = el("select", {}, el("option", { value: "" }, "All countries"), el("option", { value: "general" }, "General terms only"),
        ...countries.map(([code]) => el("option", { value: code }, state(code))));
      const box = el("input", { type: "search", spellcheck: false, autocomplete: "off", placeholder: "Such as payslip" });
      const list = el("div", { className: "sections" }), found = el("p", { className: "small", role: "status" });
      const flip = el("button", { type: "button", className: "link", onclick: () => {
        const show = [...list.children].some((d) => !d.open);
        for (const d of list.children) d.open = show;
      } });
      const relabel = () => { flip.textContent = [...list.children].some((d) => !d.open) ? "Open every section" : "Close every section"; };
      const paint = () => {
        const want = plain(box.value.trim()), open = new Set([...list.children].filter((d) => d.open).map((d) => d.dataset.section));
        const shown = all.filter((r) => (!country.value || !r.region || r.region === country.value) && r.text.includes(want));
        const sections = [...new Set(shown.map((r) => r.category))]
          .map((name) => [name, shown.filter((r) => r.category === name)])
          .map(([name, own]) => [name, own, [3, 2, 1].filter((s) => own.some((r) => r.severity === s))])
          .sort((a, b) => b[2][0] - a[2][0] || a[0].localeCompare(b[0]));
        list.replaceChildren(...sections.map(([name, own, levels]) => {
          const d = el("details", { open: Boolean(want) || open.has(name), ontoggle: relabel },
            el("summary", {}, icon("chevron"), el("b", {}, name), el("span", {}, ...levels.map(pill))),
            ...levels.map((s) => el("div", { className: "level" }, pill(s), el("ul", {}, ...own.filter((r) => r.severity === s).map((r) =>
              el("li", {}, el("b", {}, title(r)), r.region ? el("span", { className: on.includes(r.region) ? "place" : "place off" }, state(r.region)) : "", el("p", {}, r.about)))))));
          d.dataset.section = name;
          return d;
        }));
        flip.hidden = !sections.length;
        relabel();
        found.textContent = sections.length ? `${plural(sections.length, "section")}, ${plural(shown.length, "type")} of record.` : "Nothing in the list matches that.";
      };
      // Kept with the page's place in the history, so Back returns to the same view.
      country.value = now.country || "";
      box.value = now.words || "";
      country.onchange = () => { now.country = country.value; paint(); };
      box.oninput = () => { now.words = box.value; paint(); };
      paint();
      const onNow = on.map((code) => names.get(code)).filter(Boolean);
      main.replaceChildren(el("div", { className: "guide index" },
        el("div", { className: "results-top" }, el("h2", {}, "What counts as High, Medium and Low"), el("button", { type: "button", onclick: () => openFolder(at().folder) }, icon("close"), "Close")),
        el("p", {}, "A file gets its label from the words in its name or in the folders above it. If more than one fits, the most sensitive one wins."),
        el("p", {}, "General terms are always on. A country\u2019s own terms only count when that country is switched on. On now: ", el("b", {}, onNow.length ? onNow.join(", ") : "none"), "."),
        note ? el("p", { className: "small" }, note) : "",
        el("div", { className: "filters" }, el("label", {}, "Country", country), el("label", {}, "Find a word", box)),
        el("div", { className: "index-top" }, found, flip), list));
    }

    // ------------------------------------------------------------- the tour

    // A click-through of the page. Each step rings one part and says what it is
    // for. The page stays live underneath, so the part can be tried on the spot.
    let endTour = null, offer = null;
    // A small card in the corner, the first time. It does not get in the way.
    function offerTour() {
      if (wasOffered() || endTour || offer) return;
      const answer = (start) => { markOffered(); offer.remove(); offer = null; if (start) startTour(); };
      offer = el("div", { className: "tour-offer", role: "region", ariaLabel: "Tour of this page" },
        el("b", {}, "New here?"), el("p", {}, "A short tour shows what each part of this page is for. You can also start it from Help."),
        el("div", { className: "tour-buttons" }, el("button", { type: "button", onclick: () => answer(false) }, "No thanks"),
          el("button", { type: "button", className: "main-button", onclick: () => answer(true) }, "Take the tour")));
      app.append(offer);
    }
    function startTour() {
      if (endTour) endTour();
      markOffered();
      if (offer) { offer.remove(); offer = null; }
      // Both side panels are shown for the tour, then put back. On a phone the
      // folders cover the list, so they are only open for the steps about them.
      const before = { ...panes }, wasOpen = app.classList.contains("side-open");
      const showSide = (open) => { app.classList.toggle("side-open", open); paintPanes(); };
      panes.side = panes.details = true;
      showSide(true);
      const seen = (node) => node && node.getClientRects().length > 0;
      const steps = [
        { part: () => quick, side: true, title: "Start here", text: "Click High sensitivity files to see every one in a single list. Folders to check first ranks the folders that hold the most." },
        { part: () => tree, side: true, title: "Folders", text: "Click a folder\u2019s name to open it. The red number is how many highly sensitive files are inside. Untick a folder to leave it out of the totals, charts and downloads." },
        { part: () => main, list: true, title: "What is in this folder", text: "Folders and files, most sensitive first. Click a row to see it in the Details panel. Click Open to go inside." },
        { part: () => views, list: true, title: "Other ways to look", text: "The same folder as tiles or charts. Bubbles and Blocks show where the files are, Years shows when they were last changed, and Types lists what the names suggest." },
        { part: () => barBox, list: true, title: "Confidence", text: "How sure a match has to be before it counts. Slide it to the right to leave the weakest matches out of every total, chart and download. The columns show how many matches there are at each strength." },
        { part: () => details, list: true, title: "Details", text: "The folder or file you picked. Click a colour in the bar, a type, or a row under \u201CHow likely each type is here\u201D to list the files behind it." },
        { part: () => searchBox, title: "Search", text: "Type part of a name and press Enter. The results can be narrowed by sensitivity, group, type of data, date and file type." },
        { part: () => status.querySelector(".legend"), title: "What the colours mean", text: "High, Medium and Low mean a rule matched the name. No match means nothing in the name points to personal data, though the file could still hold some. Click a label to list its files." },
        { part: () => [...app.querySelectorAll(".titlebar .menu")].find((m) => m !== help && m.querySelector("summary").textContent.includes("Download")), title: "Take it with you", text: "Download saves the files on show, or a summary of every folder, as a spreadsheet." },
        { part: () => modes, title: "Investigate", text: "Switch here to read the same listing for signs of an intrusion: tools that ran, remote access, saved passwords and more, on a time line with a checklist." + (source.evidence ? " Evidence lists what else was read with it, such as the change journal and Prefetch, and what would add more." : "") },
        { part: () => help, title: "That is the tour", text: "Run it again from Help at any time. \u201CHow it works\u201D there has the same in writing." },
      ].filter((s) => seen(s.part()));
      if (!steps.length) return;
      // The part of a node that can be seen: a long folder tree is cut off by its pane.
      const onShow = (node) => {
        const r = node.getBoundingClientRect(), box = { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
        const cut = (by) => { box.left = Math.max(box.left, by.left); box.top = Math.max(box.top, by.top); box.right = Math.min(box.right, by.right); box.bottom = Math.min(box.bottom, by.bottom); };
        for (let p = node.parentElement; p; p = p.parentElement) if (getComputedStyle(p).overflow !== "visible") cut(p.getBoundingClientRect());
        cut({ left: 0, top: 0, right: innerWidth, bottom: innerHeight });
        return box.right > box.left && box.bottom > box.top ? box : r;
      };
      let n = -1;
      const ring = el("div", { className: "tour-ring", ariaHidden: "true" });
      const count = el("small"), title = el("h3"), text = el("p");
      const backButton = el("button", { type: "button", onclick: () => move(-1) }, "Back");
      const nextButton = el("button", { type: "button", className: "main-button", onclick: () => move(1) });
      const card = el("div", { className: "tour-card", role: "dialog", ariaLabel: "Tour of this page" },
        el("button", { type: "button", className: "round", ariaLabel: "Close the tour", title: "Close the tour", onclick: () => end() }, icon("close")),
        count, title, text, el("div", { className: "tour-buttons" }, backButton, nextButton));
      // Parts of the page are redrawn as it is used, so the ring is placed again and again.
      function place() {
        if (!app.isConnected) return end();
        const part = steps[n].part();
        if (!seen(part)) return;
        card.style.width = "";
        const r = onShow(part), gap = 14;
        let c = card.getBoundingClientRect();
        Object.assign(ring.style, { left: r.left - 4 + "px", top: r.top - 4 + "px", width: r.right - r.left + 8 + "px", height: r.bottom - r.top + 8 + "px" });
        const right = innerWidth - r.right - gap - 8, left = r.left - gap - 8;
        let x = r.left, y = r.top;
        if (right >= c.width) x = r.right + gap;
        else if (left >= c.width) x = r.left - gap - c.width;
        else if (innerHeight - r.bottom >= c.height + gap + 8) y = r.bottom + gap;
        else if (r.top >= c.height + gap + 8) y = r.top - gap - c.height;
        else if (Math.max(left, right) >= 240) {
          // No room at its usual width: a narrower card beside the part, not on top of it.
          card.style.width = Math.max(left, right) + "px";
          c = card.getBoundingClientRect();
          x = left >= right ? r.left - gap - c.width : r.right + gap;
        }
        else { x = r.right - c.width - 20; y = r.bottom - c.height - 20; }
        card.style.left = Math.max(8, Math.min(x, innerWidth - c.width - 8)) + "px";
        card.style.top = Math.max(8, Math.min(y, innerHeight - c.height - 8)) + "px";
      }
      async function move(by) {
        if (!steps[n + by]) return by > 0 ? end() : undefined;
        n += by;
        const step = steps[n];
        // Some steps talk about the plain list of a folder: go back to it.
        if (step.list && at().place !== "folder") { view = "list"; await go({ place: "folder", folder: at().folder }); }
        else if (step.list && view !== "list") { view = "list"; paintViews(); await guard(paintMain)(); }
        if (!endTour) return;
        showSide(!!step.side);
        count.textContent = `${n + 1} of ${steps.length}`;
        title.textContent = step.title;
        text.textContent = step.text;
        backButton.disabled = !n;
        nextButton.textContent = n === steps.length - 1 ? "Done" : "Next";
        step.part().scrollIntoView({ block: "nearest" });
        place();
        nextButton.focus({ preventScroll: true });
      }
      const onKey = (e) => {
        if (e.key === "Escape") end();
        else if (card.contains(e.target) && e.key === "ArrowRight") move(1);
        else if (card.contains(e.target) && e.key === "ArrowLeft") move(-1);
      };
      const timer = setInterval(place, 250);
      function end() {
        if (!endTour) return;
        endTour = null;
        clearInterval(timer);
        removeEventListener("resize", place);
        document.removeEventListener("keydown", onKey);
        ring.remove();
        card.remove();
        Object.assign(panes, before);
        showSide(wasOpen);
        if (app.isConnected) help.querySelector("summary").focus({ preventScroll: true });
      }
      endTour = end;
      addEventListener("resize", place);
      document.addEventListener("keydown", onKey);
      app.append(ring, card);
      move(1);
    }

    // -------------------------------------------------------- the details pane

    function paintDetails() {
      if (chosen?.file) return fileDetails(chosen.file);
      folderDetails(chosen?.folder || here.folder, !!chosen);
    }
    function fileDetails(f) {
      const line = (t, d) => d ? [el("dt", {}, t), el("dd", {}, d)] : [], sign = signOf(f), b = f.below;
      // How sure the match is, and the four answers the points came from.
      const how = hasPoints(f.confidence) && f.why ? el("div", { className: "why" }, el("span", {}, meter(f.confidence), `${SURE[sureLevel(f.confidence)]}, ${f.confidence} of ${MOST} points`),
        el("ul", {}, ...f.why.map((points, k) => el("li", { className: points ? "" : "nil" }, el("i", {}, "+" + points), WHY[k][points])))) : "";
      details.replaceChildren(el("div", { className: "big-art" }, V.fileArt(f.name, f.severity)), el("h2", {}, f.name), pill(f.severity),
        el("dl", {}, ...line("Likely type of data", f.rule), ...line("Why", f.term && `\u201C${f.term}\u201D in the ${MATCHED[f.evidence] || "name"}`), ...line("Also matched", f.also),
          ...line("Left out", b && `Matched ${b.rule}: \u201C${b.term}\u201D in the ${MATCHED[b.evidence] || "name"}. That is fewer points than the confidence bar asks for, so the file counts as no match.`),
          ...line("Confidence", how), ...line("Size", size(f.size)), ...line("Likely contents", f.contents),
          ...line("Last changed", day(f.modified)), ...line("Last opened", day(f.accessed)), ...line("Status", f.status), ...line("Folder", f.folder || "(top level)")),
        sign ? el("div", { className: "sign-box" }, el("h3", {}, icon("pulse"), "Worth investigating"), el("p", {}, el("b", {}, sign.rule.title)), el("p", { className: "small" }, sign.rule.shows),
          el("button", { type: "button", className: "link", onclick: () => { inv.picked = sign.index; go({ place: "investigate", folder: 0 }); } }, "See it in Investigate")) : "",
        at().place === "find" ? el("button", { type: "button", onclick: () => openFolder(f.folder_seq) }, "Go to its folder") : "",
        el("p", { className: "small" }, "Judged from the names, type and size only. The file has not been opened."));
    }
    function folderDetails(f, inside) {
      const total = sum(f.counts), high = f.counts[0], pick = f.state === "off" ? null : (o) => find(o, f.seq), types = el("div");
      const include = el("input", { type: "checkbox", role: "switch", checked: f.state !== "off" });
      include.indeterminate = f.state === "mixed";
      include.onchange = guard(async () => { await source.tick(f, include.checked); await ticksChanged(); });
      details.replaceChildren(
        el("div", { className: "big-art" }, V.folderArt(f.counts)), el("h2", {}, f.path ? f.name : "All files"),
        f.path.includes("\\") ? el("p", { className: "small path" }, f.path) : "",
        inside ? el("button", { type: "button", className: "main-button", onclick: () => enter(f.seq) }, "Open this folder") : "",
        el("p", { className: "hero" }, el("b", {}, num(high)), el("span", {}, (high === 1 ? "file looks" : "files look") + " highly sensitive" + (!high ? "" : high === total ? ", which is all of them" : total < high * 1.5 ? ", which is most of them" : ", about 1 in " + num(Math.round(total / high))))),
        V.splitBar(f.counts, pick), el("p", { className: "small" }, plural(total, "file") + ", " + size(f.bytes)),
        types,
        el("label", { className: "switch" }, include, el("span", {}, "Count this folder", el("small", {}, "Totals, charts and downloads"))),
        source.review ? reviewForm(f) : f.review ? decided(f.review) : "");
      if (f.state === "off" || !total) return;
      guard(async () => {
        const { cells, likely = [], forms = [] } = await source.cells({ folder: f.seq });
        const found = new Map();
        for (const c of cells) if (c[2] && c[1] > 0) { const t = found.get(c[2] + c[1]) || { rule: c[2], severity: c[1], files: 0 }; t.files += c[3]; found.set(c[2] + c[1], t); }
        const top = [...found.values()].sort((a, b) => b.severity - a.severity || b.files - a.files).slice(0, 6), most = Math.max(...top.map((t) => t.files));
        if (!top.length || !types.isConnected) return;
        types.replaceChildren(el("h3", {}, "Most sensitive types"), el("ul", { className: "top-types" }, ...top.map((t) => {
          const fill = el("i", { className: "fill " + V.colour(t.severity) });
          fill.style.width = Math.max(1, t.files / most * 100) + "%";
          return el("li", {}, el("button", { type: "button", onclick: () => pick({ rule: t.rule, severity: t.severity }) }, el("span", {}, t.rule), el("b", {}, num(t.files)), el("span", { className: "track" }, fill)));
        })));
        // [category, likelihood, files, rules]: an estimate, so it is worded as one.
        if (likely.length) types.append(el("h3", {}, "How likely each type is here"), el("ul", { className: "top-types likely" }, ...likely.slice(0, 6).map(([category, percent, files, rules]) => {
          const fill = el("i", { className: "fill" });
          fill.style.width = Math.max(1, percent) + "%";
          const row = el("button", { type: "button", onclick: () => pick({ category }) }, el("span", {}, category), el("b", {}, percent + "%"), el("span", { className: "track" }, fill));
          V.tip(row, category, percent + "% likely", plural(files, "file") + " matched by " + plural(rules, "rule"), "Click to see " + (files === 1 ? "it" : "them"));
          return el("li", {}, row);
        })), el("p", { className: "small" }, "An estimate from names. Each file counts once, under its main type. More files and more rules raise it. Click a row to see its files."));
        if (!forms.length) return;
        // [form, its name, category, the two in words, files, bytes, severity]: a guess from type and size.
        // One row for each level, so a row is never coloured for files it does not hold.
        const mostFiles = Math.max(...forms.map((c) => c[4])), inside = el("ul", { className: "top-types inside" });
        const rest = el("button", { type: "button", className: "link", onclick: () => { list(forms.length); inside.children[6]?.querySelector("button").focus(); } });
        const list = (upTo) => {
          inside.replaceChildren(...forms.slice(0, upTo).map(([form, , category, words, files, bytes, severity]) => {
            const fill = el("i", { className: "fill " + V.colour(severity) });
            fill.style.width = Math.max(1, files / mostFiles * 100) + "%";
            const row = el("button", { type: "button", onclick: () => pick({ form, category, severity }) }, el("span", {}, words), el("b", {}, num(files)), el("span", { className: "track" }, fill));
            V.tip(row, words, NAMES[severity] + " sensitivity", plural(files, "file") + ", " + size(bytes), "Click to see " + (files === 1 ? "it" : "them"));
            return el("li", {}, row);
          }));
          rest.hidden = forms.length <= upTo;
          rest.textContent = "Show " + plural(forms.length - upTo, "more row") + " (" + plural(sum(forms.slice(upTo).map((c) => c[4])), "file") + ")";
        };
        list(6);
        types.append(el("h3", {}, "What is likely inside"), inside, rest,
          el("p", { className: "small" }, "A guess from the type and size of each file whose name matched. No file has been opened. Most sensitive first. Click a row to see its files."));
      })();
    }
    // An offline copy shows the decision that was made. It cannot be changed there.
    function decided(r) {
      return el("div", { className: "review" }, el("h3", {}, "Decision"),
        el("p", {}, (DECISIONS[r.decision] || r.decision) + (r.inherited ? " (from a folder above)" : "")),
        r.note ? el("p", { className: "small" }, r.note) : "",
        r.reviewer ? el("p", { className: "small" }, "By " + r.reviewer + (r.reviewed_at ? " on " + r.reviewed_at.slice(0, 10) : "")) : "");
    }
    function reviewForm(f) {
      const own = f.review && !f.review.inherited ? f.review : null, saved = el("p", { className: "small", role: "status" });
      const decision = el("select", {}, el("option", { value: "" }, "No decision"), ...Object.entries(DECISIONS).map(([v, t]) => el("option", { value: v }, t)));
      const who = el("input", { value: reviewer, maxLength: 100, spellcheck: false }), note = el("textarea", { rows: 3, maxLength: 2000, spellcheck: false, value: own ? own.note : "" });
      if (own) decision.value = own.decision;
      return el("form", { className: "review", onsubmit: guard(async (e) => {
        e.preventDefault();
        await source.review({ path: f.path, decision: decision.value, reviewer: who.value, note: note.value });
        reviewer = who.value;
        f.review = decision.value ? { decision: decision.value, note: note.value, inherited: false } : null;
        saved.textContent = "Saved. Folders below follow this unless they have their own decision.";
      }) }, el("h3", {}, "Your decision"), f.review?.inherited ? el("p", { className: "small" }, "From a folder above: " + DECISIONS[f.review.decision]) : "",
      el("label", {}, "Decision", decision), el("label", {}, "Reviewer", who), el("label", {}, "Note", note), el("button", { className: "main-button" }, "Save"), saved);
    }

    // ----------------------------------------------------------------- start

    // Once the first folder is up, find out what Investigate would point at, and mark it in Triage.
    const noteSigns = () => { if (source.findings) findings().then((data) => { if (!data.ready || !app.isConnected) return; paintBars(); if (flagged.size && ["folder", "find"].includes(at().place)) guard(repaint)(); }, () => {}); };
    async function plant() {
      nodes.clear();
      stop = null;
      const { folder: root } = await source.folders({ parent: 0 });
      const top = treeNode(root);
      tree.replaceChildren(top.item);
      tabStop(top);
      await unfold(top);
      return top;
    }
    // Start at the first folder that has more than one thing in it.
    guard(async () => {
      if (past) return putBack();
      let n = await plant();
      await readBar();
      while (!n.f.direct && n.all?.length === 1) n = nodes.get(n.all[0].seq);
      await openFolder(n.f.seq);
      // The demo of a break-in opens on Investigate.
      if (start === "investigate" && modes) go({ place: "investigate", folder: at().folder });
      else offerTour();
      noteSigns();
    })();
    const refresh = () => guard(async () => { found = null; signs = null; inv.zoom = ""; flagged.clear(); await plant(); await readBar(); await show(true); noteSigns(); })();
    return {
      // The numbers have changed, such as the status filter: read them again and stay here.
      refresh,
      // For a saved review: the chosen dates, and drawing everything again once one is put back. Dates chosen here stay.
      dates: () => inv.dates,
      restored: (dates) => { if (dates && !inv.dates) { inv.dates = dates; inv.zoom = "all"; } readChoices(); return refresh(); },
      // The files on show, for the download.
      // What Investigate is limited to, for the report: the chosen dates, and where each finding in them is put.
      async scope() {
        if (!inv.dates || !source.findings) return null;
        const data = await findings();
        return data.ready ? { ...inv.dates, at: Object.fromEntries(data.items.filter((it) => !it.run).map((it) => [it.f.id, it.t === null ? "" : new Date(it.t).toISOString().slice(0, 19).replace("T", " ")])) } : null;
      },
      filters: () => at().place === "find" ? { ...at().filters, folder: at().folder } : { ...NO_FILTERS, folder: at()?.folder || 0 },
      close: () => { if (endTour) endTour(); closeAbout(); removeEventListener("click", closeAbout); removeEventListener("popstate", onPop); root.replaceChildren(); },
      tour: () => startTour(),
      snapshot,
    };
  }

  // A button that drops down a list of actions.
  function menu(label, picture, items) {
    const list = el("div", { className: "menu-list" }), box = el("details", { className: "menu" }, el("summary", { title: label }, icon(picture), el("span", {}, label)), list);
    list.append(...items.filter(Boolean).map(([text, act, note]) => {
      const inside = [el("span", {}, text), note ? el("small", {}, note) : ""];
      return typeof act === "string" ? el("a", { href: act }, ...inside) : el("button", { type: "button", onclick: () => { box.open = false; act(); } }, ...inside);
    }));
    document.addEventListener("click", (e) => { if (!box.contains(e.target)) box.open = false; });
    box.addEventListener("keydown", (e) => { if (e.key === "Escape") { box.open = false; box.querySelector("summary").focus(); } });
    return box;
  }
  // The last is for the tests: how a finding's records are read.
  return { open, menu, reads: { timesOf, spanOf, placeOf, runsBy, startedBy, alikeName } };
})();
