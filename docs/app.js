"use strict";
// File and folder names are untrusted: they only ever reach the page through
// textContent. The listing itself stays in the worker.
(() => {
  // GitHub Pages cannot send a header that stops other sites framing this page.
  if (window.top !== window.self) {
    document.body.textContent = "Open this page in its own tab to use it.";
    return;
  }
  const RULES = window.JEB_RULES;
  const $ = (id) => document.getElementById(id);
  const num = (n) => Number(n || 0).toLocaleString("en-GB");
  const size = (b) => b >= 1e9 ? (b / 1e9).toFixed(1) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : num(Math.ceil((b || 0) / 1e3)) + " KB";
  const EVIDENCE = { name: "File name", folder: "Folder name", both: "File and folder name" };
  const PAGE = 100;
  const CHILD_PAGE = 300;

  let worker = null, summary = null, offset = 0, folder = null, picked = null, turn = 0, sideTurn = 0, tickTurn = 0, nextId = 0;
  const waiting = new Map();

  function el(tag, props = {}, ...kids) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids.filter((k) => k !== null && k !== undefined && k !== "").map((k) => k instanceof Node ? k : String(k)));
    return node;
  }
  const say = (text) => { $("message").textContent = text || ""; $("message").hidden = !text; };
  const severity = (s) => el("span", { className: "s" + s }, RULES.severities[s]);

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

  function stop(message) {
    if (worker) worker.terminate();
    worker = null;
    for (const { reject } of waiting.values()) reject(new Error("Stopped"));
    waiting.clear();
    $("working").hidden = true;
    $("content").hidden = true;
    $("help").hidden = false;
    say(message);
  }

  function load(file) {
    stop("");
    $("announce").textContent = "";
    summary = null;
    worker = startWorker();
    $("working").hidden = false;
    $("progress").value = 0;
    $("progress-text").textContent = "Opening";
    $("source").textContent = "File: " + file.name + " (" + size(file.size) + ")";
    worker.postMessage({ type: "load", file, rules: RULES, includeDeleted: $("deleted").checked });
  }

  function receive(data) {
    if (data.type === "progress") {
      $("progress").value = data.fraction;
      $("progress-text").textContent = data.sorting ? "Sorting " + num(data.files) + " files into folders"
        : Math.floor(data.fraction * 100) + "% read, " + num(data.files) + " files";
    } else if (data.type === "error") {
      stop(data.message);
    } else if (data.type === "done") {
      $("working").hidden = true;
      render(data.summary);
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
  const guard = (fn) => async (...a) => {
    try { say(""); await fn(...a); } catch (e) { if (e.message !== "Stopped") say(e.message); }
  };

  function render(s) {
    summary = s;
    folder = null;
    picked = null;
    offset = 0;
    $("content").hidden = false;
    $("help").hidden = true;
    $("announce").textContent = "Results ready. " + num(s.files) + " files, " + num(s.severities[3]) + " high sensitivity.";
    $("source").textContent += ". Read as " + s.format + ". " + num(s.folders) + " folders.";
    $("warnings").hidden = !s.warnings.length;
    $("warnings").replaceChildren(...s.warnings.map((w) => el("li", {}, w)));

    $("h-status").hidden = !s.hasStatus;
    $("f-severity").replaceChildren(el("option", { value: "" }, "All"),
      ...[3, 2, 1, 0, -1].map((v) => el("option", { value: v }, RULES.severities[v])));
    $("f-rule").replaceChildren(el("option", { value: "" }, "All"));
    $("f-evidence").value = "";
    $("q").value = "";
    paintTotals(s);
    side();
    $("tree").replaceChildren();
    guard(async () => {
      $("tree").append(treeItem(await ask("node", { seq: 0 })));
      $("tree").querySelector(".twist:not(:disabled)")?.click();
    })();
    tab("tree");
  }

  // Tiles and tables for the ticked folders.
  function paintTotals(s) {
    $("ticked").hidden = !s.custom;
    const tile = (label, value, cls = "") => el("div", { className: "tile" }, el("b", { className: cls }, value), el("span", {}, label));
    $("tiles").replaceChildren(tile("Files", num(s.files)), tile("Size", size(s.bytes)),
      ...[3, 2, 1, 0, -1].map((v) => tile(RULES.severities[v], num(s.severities[v]), "s" + v)));

    $("types").replaceChildren(...(s.rules.length ? s.rules.map((r) => el("tr", {},
      el("td", {}, el("button", { type: "button", className: "link", onclick: () => showFiles({ rule: r.id }) }, r.label), el("small", {}, r.category)),
      el("td", {}, severity(r.severity)), el("td", { className: "n" }, num(r.files)), el("td", { className: "n" }, size(r.bytes)),
      el("td", { className: "n" }, num(r.onName)), el("td", { className: "n" }, num(r.folderOnly))))
      : [el("tr", {}, el("td", { colSpan: 6 }, "No names matched any data type."))]));

    const keep = $("f-rule").value;
    $("f-rule").replaceChildren(el("option", { value: "" }, "All"), ...s.rules.map((r) => el("option", { value: r.id }, r.label)));
    $("f-rule").value = s.rules.some((r) => String(r.id) === keep) ? keep : "";
  }

  // Set one box and row from the worker's answer.
  function paintTick(box, state) {
    box.checked = state.on;
    box.indeterminate = state.mixed;
    box.closest(".row").classList.toggle("off", !state.on && !state.mixed);
  }

  async function setTick(seq, on) {
    const mine = ++tickTurn;
    const boxes = [...document.querySelectorAll("#tree input")];
    const result = await ask("tick", { seq, on, show: boxes.map((b) => Number(b.dataset.seq)) });
    if (mine !== tickTurn) return; // a newer tick is on its way
    boxes.forEach((box, i) => paintTick(box, result.states[i]));
    offset = 0;
    paintTotals(result);
    $("announce").textContent = "Totals updated. " + num(result.files) + " files, " + num(result.severities[3]) + " high sensitivity.";
    if (picked) await side(picked);
  }

  // The panel beside the tree: the files directly inside one folder.
  async function side(f) {
    const mine = ++sideTurn;
    picked = f || null;
    if (!f) return $("side").replaceChildren(el("p", {}, "Choose a folder name to see the files in it."));
    const data = await ask("files", { filters: { folder: f.seq, direct: true, q: "", severity: null, rule: 0, evidence: "" }, offset: 0, limit: PAGE });
    const box = $("tree").querySelector(`input[data-seq="${f.seq}"]`);
    if (mine !== sideTurn) return;
    const off = box && !box.checked;
    $("side").replaceChildren(
      el("h2", {}, f.seq ? f.name : "All files"),
      el("p", { className: "small" }, f.path || "(top level)"),
      el("ul", { className: "inside" }, ...data.rows.map((x) => el("li", {}, x.name,
        el("small", {}, x.rule || RULES.severities[x.severity], x.rule ? ", " : null, x.rule ? severity(x.severity) : null)))),
      el("p", { className: "small" }, data.total > data.rows.length ? "Showing the first " + num(data.rows.length) + " of " + num(data.total) + " files directly in this folder."
        : data.total ? "" : off ? "This folder is unticked, so its files are left out." : "No files directly in this folder."),
      ...(off ? [] : [el("button", { type: "button", onclick: () => showFiles({ folder: f }) }, "See all, with subfolders")]));
  }

  function tab(name) {
    for (const b of document.querySelectorAll("[data-tab]")) {
      const on = b.dataset.tab === name;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
      $("tab-" + b.dataset.tab).hidden = !on;
    }
    if (name === "files") guard(files)();
  }

  function treeItem(f) {
    const label = f.seq ? f.name : "All files";
    const kids = el("ul", { hidden: true });
    const twist = el("button", { type: "button", className: "twist", ariaLabel: "Open " + label, ariaExpanded: "false" }, f.hasChildren ? "\u25B8" : "");
    twist.disabled = !f.hasChildren;
    let loaded = 0;
    async function more() {
      const { folders, more: rest } = await ask("children", { seq: f.seq, offset: loaded, limit: CHILD_PAGE });
      loaded += folders.length;
      kids.querySelector(":scope > .more")?.remove();
      const added = folders.map(treeItem);
      kids.append(...added);
      // "Show more" has gone, so move focus to the first folder it added.
      if (loaded > folders.length) added[0]?.querySelector("button:not(:disabled)")?.focus();
      if (rest) kids.append(el("li", { className: "more" }, el("button", { type: "button", onclick: guard(more) }, "Show more folders")));
    }
    twist.onclick = guard(async () => {
      if (!loaded) { twist.disabled = true; try { await more(); } finally { twist.disabled = false; } }
      kids.hidden = !kids.hidden;
      twist.textContent = kids.hidden ? "\u25B8" : "\u25BE";
      twist.ariaExpanded = String(!kids.hidden);
    });
    // The hidden words tell a screen reader which column each number is.
    const count = (n, v, what) => el("span", { className: n && v ? "s" + v : "" }, num(n), el("span", { className: "sr" }, " " + what));
    const box = el("input", { type: "checkbox", ariaLabel: "Include " + label });
    box.dataset.seq = f.seq;
    box.onchange = guard(() => setTick(f.seq, box.checked));
    const name = el("button", { type: "button", className: "link", onclick: guard(async () => {
      document.querySelector(".row.on")?.classList.remove("on");
      name.closest(".row").classList.add("on");
      await side(f);
    }) }, label);
    const item = el("li", {}, el("div", { className: "row" },
      el("span", {}, twist, box, name),
      el("span", {}, size(f.bytes), el("span", { className: "sr" }, " in size")),
      count(f.files, 0, "files"), count(f.high, 3, "high"), count(f.medium, 2, "medium"), count(f.low, 1, "low")), kids);
    paintTick(box, f);
    return item;
  }

  const filters = () => ({
    folder: folder ? folder.seq : null,
    q: $("q").value.trim(),
    severity: $("f-severity").value === "" ? null : Number($("f-severity").value),
    rule: Number($("f-rule").value) || 0,
    evidence: $("f-evidence").value,
  });

  function showFiles(o) {
    folder = o.folder && o.folder.seq ? o.folder : null;
    offset = 0;
    $("q").value = "";
    $("f-severity").value = "";
    $("f-rule").value = o.rule || "";
    $("f-evidence").value = "";
    tab("files");
    $("t-files").focus();
  }

  async function files() {
    const mine = ++turn;
    $("scope").hidden = !folder;
    $("scope").replaceChildren("Inside: " + (folder ? folder.path : ""), " ",
      el("button", { type: "button", onclick: () => { folder = null; offset = 0; $("q").focus(); guard(files)(); } }, "Show all folders"));
    const data = await ask("files", { filters: filters(), offset, limit: PAGE });
    if (mine !== turn) return; // a newer search has started
    const columns = summary.hasStatus ? 6 : 5;
    $("files").replaceChildren(...(data.rows.length ? data.rows.map((f) => el("tr", {},
      el("td", {}, f.name, el("small", {}, f.folder || "(top level)")),
      el("td", {}, f.rule || RULES.severities[f.severity], f.rule ? el("small", {}, severity(f.severity)) : null, f.also ? el("small", {}, "Also: " + f.also) : null),
      el("td", {}, f.term, f.evidence ? el("small", {}, EVIDENCE[f.evidence]) : null),
      el("td", { className: "n" }, size(f.size)), el("td", {}, f.modified),
      summary.hasStatus ? el("td", {}, f.status) : null))
      : [el("tr", {}, el("td", { colSpan: columns }, "No files match."))]));
    $("prev").disabled = !offset;
    $("next").disabled = offset + data.rows.length >= data.total;
    $("page").textContent = data.total ? `Files ${num(offset + 1)} to ${num(offset + data.rows.length)} of ${num(data.total)}` : "";
  }

  async function download(kind, button) {
    button.disabled = true;
    try {
      const blob = await ask("csv", { kind, filters: filters() });
      const a = el("a", { href: URL.createObjectURL(blob), download: "triage-" + kind + ".csv" });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    } finally { button.disabled = false; }
  }

  $("file").onchange = () => { if ($("file").files[0]) load($("file").files[0]); };
  // Stop the browser opening a file dropped anywhere on the page.
  addEventListener("dragover", (e) => { e.preventDefault(); $("drop").classList.add("over"); });
  addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("drop").classList.remove("over"); });
  addEventListener("drop", (e) => {
    e.preventDefault();
    $("drop").classList.remove("over");
    const file = e.dataTransfer && e.dataTransfer.files[0];
    if (file) load(file);
  });
  $("cancel").onclick = () => { stop("Cancelled."); $("file").value = ""; };

  for (const b of document.querySelectorAll("[data-tab]")) {
    b.onclick = () => tab(b.dataset.tab);
    b.onkeydown = (e) => {
      const all = [...document.querySelectorAll("[data-tab]")];
      const at = all.indexOf(b);
      const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: all.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      const next = all[(to + all.length) % all.length];
      tab(next.dataset.tab);
      next.focus();
    };
  }
  $("tick-all").onclick = guard(() => setTick(0, true));
  $("tick-reset").onclick = guard(async () => { await setTick(0, true); $("t-" + currentTab()).focus(); });
  $("tick-none").onclick = guard(() => setTick(0, false));
  const currentTab = () => document.querySelector('[data-tab][aria-selected="true"]').dataset.tab;
  $("filters").onsubmit = (e) => { e.preventDefault(); offset = 0; guard(files)(); };
  $("clear").onclick = () => showFiles({});
  $("prev").onclick = () => { offset = Math.max(0, offset - PAGE); guard(files)(); };
  $("next").onclick = () => { offset += PAGE; guard(files)(); };
  $("dl-folders").onclick = () => guard(download)("folders", $("dl-folders"));
  $("dl-files").onclick = () => guard(download)("files", $("dl-files"));

  const commands = [...document.querySelectorAll("#help pre")];
  for (const pre of commands) {
    if (pre.dataset.shell) pre.dataset.text = pre.textContent;
    const b = el("button", { type: "button" }, "Copy");
    b.onclick = async () => {
      try {
        await navigator.clipboard.writeText(pre.textContent);
        b.textContent = "Copied";
      } catch (e) {
        getSelection().selectAllChildren(pre);
        b.textContent = "Press Ctrl+C";
      }
      setTimeout(() => { b.textContent = "Copy"; }, 2000);
    };
    pre.after(b);
  }
  $("target").oninput = () => {
    // Characters Windows does not allow in a path, plus % which cmd expands.
    const path = $("target").value.trim(), bad = !path || /["<>|?*%]/.test(path);
    $("target-message").textContent = bad ? "Enter a folder such as D:\\Share. It cannot contain \" < > | ? * or %." : "";
    if (bad) return;
    // A closing backslash would escape the quote in cmd; "D:\\." means the same drive root.
    const cmd = path.endsWith("\\") ? path + "." : path;
    for (const pre of commands) {
      if (pre.dataset.shell) {
        pre.textContent = pre.dataset.text.replace("{folder}", () => pre.dataset.shell === "ps" ? path.replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&") : cmd);
      }
    }
  };
  $("target").oninput();

  if (!window.DecompressionStream) say("This browser is old. Zip and gzip files will not open. Use a current Chrome, Edge or Firefox.");
})();
