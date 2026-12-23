"use strict";
// The website: reads a listing in a worker and hands it to the file browser in
// explorer.js. The listing itself stays in the worker.
(() => {
  // GitHub Pages cannot send a header that stops other sites framing this page.
  if (window.top !== window.self) {
    document.body.textContent = "Open this page in its own tab to use it.";
    return;
  }
  const RULES = window.JEB_RULES;
  const $ = (id) => document.getElementById(id);
  const { el, icon, num, size } = Visuals;
  let worker = null, explorer = null, custom = false, nextId = 0;
  const waiting = new Map();
  let sayTimer = 0, held = false;
  // What an import has to say is held, because the file browser clears this line at its first step.
  const say = (text, hold) => {
    if (!text && held) return;
    clearTimeout(sayTimer);
    held = !!(text && hold);
    $("message").textContent = text || "";
    $("message").hidden = !text;
    if (text) sayTimer = setTimeout(() => { held = false; say(""); }, hold ? 30000 : 12000);
  };

  // A blob: worker takes on this page's security policy. See worker.js.
  function startWorker() {
    // The readers in docs/evidence go in as text, ahead of the worker: each is one function with all it needs.
    const readers = Object.entries(window.TRAWL_READERS || {}).map(([kind, reader]) => `try { self.TRAWL_READ[${JSON.stringify(kind)}] = (${reader.toString()})(); } catch (e) { /* that kind is left unread */ }\n`);
    const url = URL.createObjectURL(new Blob(['"use strict";\nself.TRAWL_READ = {};\n', ...readers, "(", window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
    const w = new Worker(url);
    let started = false;
    w.onmessage = ({ data }) => {
      if (!started) { started = true; URL.revokeObjectURL(url); }  // some browsers load it late
      if (w === worker) receive(data);
    };
    w.onerror = () => { if (w === worker) stop("The reader stopped, most likely because the browser ran out of memory. Close other tabs, or split the listing."); };
    return w;
  }

  const screen = (name) => { for (const id of ["start", "working", "browser"]) $(id).hidden = id !== name; };

  function stop(message) {
    if (worker) worker.terminate();
    worker = null;
    for (const { reject } of waiting.values()) reject(new Error("Stopped"));
    waiting.clear();
    explorer?.close();
    explorer = null;
    $("file").value = "";
    screen("start");
    held = false;
    say(message);
  }

  // ``given`` is one listing, or the files of a collection as { file, path }. ``start`` is "investigate" for a
  // made-up break-in, which opens there, and ``story`` is the one it is.
  let startAt = "", told = null, opened = [];
  function load(given, start = "", story = null) {
    const files = Array.isArray(given) ? given : [{ file: given, path: given.name }];
    if (!files.length) return;
    stop("");
    opened = files;
    startAt = start;
    told = story;
    worker = startWorker();
    screen("working");
    scrollTo(0, 0);
    $("announce").textContent = "";
    $("progress").value = 0;
    $("progress-text").textContent = "Opening";
    $("working-name").textContent = files[0].file.name + (files.length > 1 ? ` and ${num(files.length - 1)} more` : "");
    custom = false;
    // Rules and detectors that belong to a country only run when it is ticked.
    const on = new Set(countries), keep = (x) => !x.region || on.has(x.region);
    const rules = { ...RULES, patterns: RULES.patterns.filter(keep), detectors: RULES.detectors.filter(keep), folderDetectors: RULES.folderDetectors.filter(keep) };
    worker.postMessage({ type: "load", files, rules, includeDeleted: $("deleted").checked });
  }

  // The chosen countries are remembered in this browser only.
  const known = new Set(RULES.regions.map(([code]) => code));
  let countries = RULES.defaultRegions;
  try {
    const saved = JSON.parse(localStorage.getItem("jeb-countries"));
    if (Array.isArray(saved)) countries = saved.filter((code) => known.has(code));
  } catch { /* storage is off, or holds something else */ }
  function showCountries() {
    const names = RULES.regions.filter(([code]) => countries.includes(code)).map(([, name]) => name);
    $("countries-now").textContent = names.length ? names.join(", ") : "none, general terms only";
  }
  for (const continent of new Set(RULES.regions.map((r) => r[2]))) {
    const group = el("fieldset", {}, el("legend", {}, continent));
    for (const [code, name, where] of RULES.regions) {
      if (where !== continent) continue;
      const box = el("input", { type: "checkbox", checked: countries.includes(code) });
      box.onchange = () => {
        countries = RULES.regions.map(([c]) => c).filter((c) => c === code ? box.checked : countries.includes(c));
        try { localStorage.setItem("jeb-countries", JSON.stringify(countries)); } catch { /* not remembered */ }
        showCountries();
      };
      group.append(el("label", { className: "check" }, box, name));
    }
    $("countries").append(group);
  }
  showCountries();

  function receive(data) {
    if (data.type === "progress") {
      $("progress").value = data.fraction;
      $("progress-text").textContent = data.sorting ? "Sorting " + num(data.files) + " files into folders"
        : (data.what ? data.what + ". " : "") + Math.floor(data.fraction * 100) + "% read, " + num(data.files) + " files";
    } else if (data.type === "error") {
      stop(data.message);
    } else if (data.type === "done") {
      browse(data.summary);
    } else {
      const pending = waiting.get(data.id);
      waiting.delete(data.id);
      if (!pending) return;
      if (data.error) pending.reject(new Error(data.error));
      else pending.resolve(data.result);
    }
  }

  function ask(type, args) {
    return new Promise((resolve, reject) => {
      if (!worker) return reject(new Error("Stopped"));
      const id = ++nextId;
      waiting.set(id, { resolve, reject });
      worker.postMessage({ type, id, ...args });
    });
  }

  const tick = async (seq, on) => { ({ custom } = await ask("tick", { seq, on })); };
  const source = {
    folders: (o) => ask("folders", o),
    map: (o) => ask("map", o),
    cells: (o) => ask("cells", o),
    hot: (o) => ask("hot", o),
    files: ({ offset, limit, ...filters }) => ask("files", { filters, offset, limit }),
    ticked: () => custom,
    tick: (f, on) => tick(f.seq, on),
    tickAll: (on) => tick(0, on),
    index: () => ({ rows: [...RULES.patterns, ...RULES.detectors, ...RULES.folderDetectors], countries: RULES.regions, on: countries }),
    findings: () => ask("findings", {}),
    learn: window.TRAWL_LEARN || {},
    check: (o) => ask("check", o),
    // The confidence bar: with a number it is moved there. Either way, where it is and what it leaves out.
    bar: (level) => ask("bar", { level }),
    // What a collection held besides its file list, and everything its evidence saw between two times.
    evidence: () => ask("evidence", {}),
    events: (o) => ask("events", o),
    addEvidence: () => $("more").click(),
  };

  function browse(s) {
    const name = $("working-name").textContent;
    $("announce").textContent = "Results ready. " + num(s.files) + " files, " + num(s.high) + " high sensitivity.";
    screen("browser");
    explorer = Explorer.open($("browser"), source, {
      say, start: startAt,
      // The Report page: the case report as it will be downloaded, and the rest there is to take away.
      report: { preview: () => ask("report", { name, learn: window.TRAWL_LEARN || {} }), items: [
        ["Report", "one HTML file", "What was read, the machine, every finding with what it shows, and how to check each one by hand. Prints to PDF.", () => report(name)],
        ["Time line", "CSV", "Every finding and everything the evidence saw, oldest first. Opens in Excel, Timeline Explorer and Timesketch.", () => download("timeline")],
        ["Findings", "CSV", "The checklist: what was found, what it shows, what it cannot show, ticked or not.", () => download("findings")],
        ["Offline copy", "one HTML file", "The file browser with this listing inside, to reopen later or hand to a colleague.", () => offline(name)]] },
      left: [el("span", { className: "brand" }, Visuals.folderArt([1, 1, 1, 0, 0]), "Trawl", el("small", { title: name }, name))],
      right: [
        ...(told ? [el("button", { type: "button", onclick: () => tell(told) }, icon("help"), "The story")] : []),
        el("button", { type: "button", onclick: () => stop("") }, icon("add"), "Open another"),
        Explorer.menu("Download", "download", [
          ["Files here and below", () => download("files"), "CSV of this folder or search, without folders left out"],
          ["Folder summary", () => download("folders"), "CSV of every ticked folder. These hold file names, so store them safely."],
          ["Time line", () => download("timeline"), "CSV of every finding and everything the evidence saw, oldest first. Timesketch and Timeline Explorer open it."],
          ["Findings", () => download("findings"), "CSV of what Investigate found, with the checklist and what each one shows"],
          ["Case report", () => report(name), "One page to keep or print: what was read, the machine, and every finding with what it shows and what to do next"],
          ["Offline copy", () => offline(name), "One HTML file with this view inside, to open without internet. It holds every file name."]]),
      ],
    });
    say([`Read as ${s.format}.`, ...s.warnings].slice(s.warnings.length ? 0 : 1).join(" "), true);
  }

  // What happened in a made-up break-in, to check against what Investigate found.
  function tell(story) {
    const box = el("dialog", { className: "story" }, el("h2", {}, story.title),
      el("p", {}, "This one is made up, so here is what happened. Zoom in on each day of the time line to follow it."),
      el("ol", {}, ...story.steps.map(([when, what]) => el("li", {}, el("b", {}, when), el("span", {}, what)))),
      el("button", { type: "button", className: "main-button", onclick: () => box.close() }, "Close"));
    box.addEventListener("close", () => box.remove());
    document.body.append(box);
    box.showModal();
  }

  function saveAs(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }

  async function report(name) {
    say("");
    try { saveAs(await ask("report", { name, learn: window.TRAWL_LEARN || {} }), "trawl-case-report.html"); }
    catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  async function download(kind) {
    say("");
    try { saveAs(await ask("csv", { kind, filters: explorer.filters() }), (kind === "timeline" || kind === "findings" ? "trawl-" : "triage-") + kind + ".csv"); }
    catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  // The page an offline copy is made from is only fetched when one is asked for.
  let offlinePage = null;
  const offlineParts = () => offlinePage || (offlinePage = new Promise((resolve, reject) => {
    const script = el("script", { src: "offline.js" });
    script.onload = () => resolve(window.JEB_OFFLINE);
    script.onerror = () => { offlinePage = null; script.remove(); reject(new Error("The offline page could not be loaded. Check the connection and try again.")); };
    document.head.append(script);
  }));

  // One HTML file: the file browser with the ticked folders' results inside it.
  async function offline(name) {
    say("Making the offline copy.");
    try {
      const [head, tail] = await offlineParts();
      const names = RULES.regions.filter(([code]) => countries.includes(code)).map(([, n]) => n);
      const { data, files } = await ask("pack", { name, countries: names });
      saveAs(new Blob([head, data, tail], { type: "text/html" }), "trawl-offline.html");
      say("Offline copy saved with " + num(files) + " files. It holds every file name, so store it safely.");
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  const chosen = (input) => [...input.files].map((file) => ({ file, path: file.webkitRelativePath || file.name }));
  $("file").onchange = () => load(chosen($("file")));
  // More files for what is open: everything is read again together.
  $("more").onchange = () => { const files = [...opened, ...chosen($("more"))]; $("more").value = ""; load(files, "", told); };
  // What was dropped: files, and every file in any folder, each with its path.
  async function dropped(items) {
    const out = [], entries = [...items].map((item) => (item.webkitGetAsEntry ? item.webkitGetAsEntry() : null) || item.getAsFile()).filter(Boolean);
    const walk = async (entry) => {
      if (out.length >= 200000) return;
      if (entry instanceof File) out.push({ file: entry, path: entry.name });
      else if (entry.isFile) out.push({ file: await new Promise((done, fail) => entry.file(done, fail)), path: entry.fullPath.replace(/^\//, "") });
      else if (entry.isDirectory) {
        const reader = entry.createReader();
        for (;;) {
          const some = await new Promise((done, fail) => reader.readEntries(done, fail));
          if (!some.length) break;
          for (const one of some) await walk(one);
        }
      }
    };
    for (const entry of entries) await walk(entry);
    return out;
  }
  // Stop the browser opening a file dropped anywhere on the page.
  addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
  addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("over");
    if (!e.dataTransfer || !e.dataTransfer.items.length) return;
    dropped(e.dataTransfer.items).then((files) => load(files), () => say("The browser could not read what was dropped. Choose the files instead."));
  });
  $("cancel").onclick = () => stop("");
  $("demo").onclick = () => load(window.JEB_SAMPLE.file());
  // The made-up break-ins: one button each, shown when asked for.
  $("stories").append(el("h3", {}, "Pick a made-up break-in"), el("p", {}, "The same made-up drive after seven different ways in, each as a collection: a file list with its change journal, Prefetch files and Recycle Bin records. Each opens on the time line, and The story at the top says what happened."),
    el("div", { className: "story-list" }, ...window.JEB_SAMPLE.stories.map((s) => el("button", { type: "button", onclick: () => load(window.JEB_SAMPLE.collection(s.id), "investigate", s) },
      el("b", {}, s.title), el("small", {}, s.days), el("span", {}, s.line)))));
  $("demo-investigate").onclick = () => {
    $("stories").hidden = !$("stories").hidden;
    $("demo-investigate").ariaExpanded = String(!$("stories").hidden);
    if (!$("stories").hidden) $("stories").scrollIntoView({ block: "nearest", behavior: "smooth" });
  };

  $("brand").prepend(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("drop-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("working-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  Visuals.terminals($("ways"));
  const show = Visuals.dots($("show"), window.JEB_SAMPLE.cells, null);
  $("show-choice").append(Visuals.choice("Group the dots by", [["severity", "Sensitivity"], ["rule", "Type"], ["year", "Year"]], "severity", show.group));

  if (!window.DecompressionStream) say("This browser is old. Zip and gzip files will not open. Use a current Chrome, Edge or Firefox.");
})();
