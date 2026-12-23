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
    const url = URL.createObjectURL(new Blob(['"use strict";\n(', window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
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

  // ``start`` is "investigate" for the demo of a break-in, which opens there.
  let startAt = "";
  function load(file, start = "") {
    stop("");
    startAt = start;
    worker = startWorker();
    screen("working");
    scrollTo(0, 0);
    $("announce").textContent = "";
    $("progress").value = 0;
    $("progress-text").textContent = "Opening";
    $("working-name").textContent = file.name;
    custom = false;
    // Rules and detectors that belong to a country only run when it is ticked.
    const on = new Set(countries), keep = (x) => !x.region || on.has(x.region);
    const rules = { ...RULES, patterns: RULES.patterns.filter(keep), detectors: RULES.detectors.filter(keep), folderDetectors: RULES.folderDetectors.filter(keep) };
    worker.postMessage({ type: "load", file, rules, includeDeleted: $("deleted").checked });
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
        : Math.floor(data.fraction * 100) + "% read, " + num(data.files) + " files";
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
    check: (o) => ask("check", o),
    // The confidence bar: with a number it is moved there. Either way, where it is and what it leaves out.
    bar: (level) => ask("bar", { level }),
  };

  function browse(s) {
    const name = $("working-name").textContent;
    $("announce").textContent = "Results ready. " + num(s.files) + " files, " + num(s.high) + " high sensitivity.";
    screen("browser");
    explorer = Explorer.open($("browser"), source, {
      say, start: startAt,
      left: [el("span", { className: "brand" }, Visuals.folderArt([1, 1, 1, 0, 0]), "Trawl", el("small", { title: name }, name))],
      right: [
        el("button", { type: "button", onclick: () => stop("") }, icon("add"), "Open another"),
        Explorer.menu("Download", "download", [
          ["Files here and below", () => download("files"), "CSV of this folder or search, without folders left out"],
          ["Folder summary", () => download("folders"), "CSV of every ticked folder. These hold file names, so store them safely."],
          ["Offline copy", () => offline(name), "One HTML file with this view inside, to open without internet. It holds every file name."]]),
      ],
    });
    say([`Read as ${s.format}.`, ...s.warnings].slice(s.warnings.length ? 0 : 1).join(" "), true);
  }

  function saveAs(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }

  async function download(kind) {
    say("");
    try { saveAs(await ask("csv", { kind, filters: explorer.filters() }), "triage-" + kind + ".csv"); }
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

  $("file").onchange = () => { if ($("file").files[0]) load($("file").files[0]); };
  // Stop the browser opening a file dropped anywhere on the page.
  addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("over"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("over"); });
  addEventListener("drop", (e) => {
    e.preventDefault();
    document.body.classList.remove("over");
    const file = e.dataTransfer && e.dataTransfer.files[0];
    if (file) load(file);
  });
  $("cancel").onclick = () => stop("");
  $("demo").onclick = () => load(window.JEB_SAMPLE.file());
  $("demo-investigate").onclick = () => load(window.JEB_SAMPLE.file(), "investigate");

  $("brand").prepend(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("drop-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  $("working-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  Visuals.terminals($("ways"));
  const show = Visuals.dots($("show"), window.JEB_SAMPLE.cells, null);
  $("show-choice").append(Visuals.choice("Group the dots by", [["severity", "Sensitivity"], ["rule", "Type"], ["year", "Year"]], "severity", show.group));

  if (!window.DecompressionStream) say("This browser is old. Zip and gzip files will not open. Use a current Chrome, Edge or Firefox.");
})();
