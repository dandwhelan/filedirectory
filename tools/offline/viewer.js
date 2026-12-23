"use strict";
// The page inside an offline copy. It unpacks the results kept in this file and
// shows them in the file browser from explorer.js. Nothing is fetched and
// nothing leaves the computer: the page's security policy allows no requests.
(() => {
  const $ = (id) => document.getElementById(id);
  const { el, num } = Visuals;
  let worker = null, explorer = null, custom = false, nextId = 0, sayTimer = 0;
  const waiting = new Map();
  const say = (text) => {
    clearTimeout(sayTimer);
    $("message").textContent = text || "";
    $("message").hidden = !text;
    if (text) sayTimer = setTimeout(say, 12000);
  };
  // For a problem that leaves nothing to show: the message stays up.
  function fail(text) {
    if (worker) worker.terminate();
    worker = null;
    clearTimeout(sayTimer);
    $("working").hidden = true;
    $("browser").hidden = true;
    $("message").textContent = text;
    $("message").hidden = false;
  }

  // The results are gzipped and written as base64 in the "pack" element.
  function packed() {
    const text = $("pack").textContent, parts = [], step = 1 << 20; // a multiple of 4
    if (!text || text.startsWith("@@")) return null;
    for (let at = 0; at < text.length; at += step) {
      const binary = atob(text.slice(at, at + step)), bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      parts.push(bytes);
    }
    $("pack").textContent = ""; // the worker has its own copy from here on
    return new Blob(parts);
  }

  // A blob: worker takes on this page's security policy. See worker.js.
  function startWorker() {
    const url = URL.createObjectURL(new Blob(['"use strict";\n(', window.JEB_WORKER.toString(), ")();\n"], { type: "text/javascript" }));
    const w = new Worker(url);
    let started = false;
    w.onmessage = ({ data }) => {
      if (!started) { started = true; URL.revokeObjectURL(url); }
      if (w === worker) receive(data);
    };
    w.onerror = () => { if (w === worker) fail("This offline copy could not be opened, most likely because the browser ran out of memory. Close other tabs and open it again."); };
    return w;
  }

  function receive(data) {
    if (data.type === "progress") {
      $("progress").value = data.fraction;
      $("progress-text").textContent = data.sorting ? "Sorting " + num(data.files) + " files into folders" : num(data.files) + " files";
    } else if (data.type === "error") {
      fail(data.message);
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

  function browse(s) {
    const from = s.pack;
    if (!from) return fail("This file does not hold an offline copy.");
    const made = new Date(from.made), when = isNaN(made) ? "" : made.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
    const source = {
      folders: (o) => ask("folders", o),
      map: (o) => ask("map", o),
      cells: (o) => ask("cells", o),
      hot: (o) => ask("hot", o),
      files: ({ offset, limit, ...filters }) => ask("files", { filters, offset, limit }),
      ticked: () => custom,
      // Unticking here changes this view only. The file itself never changes.
      tick: (f, on) => tick(f.seq, on),
      tickAll: (on) => tick(0, on),
      // The confidence bar. Moving it here changes this view only.
      bar: (level) => ask("bar", { level }),
      index: () => {
        const { rows, countries } = window.JEB_RULES.index;
        return { rows, countries, on: countries.filter(([, name]) => from.countries.includes(name)).map(([code]) => code),
          note: "This is the standard list. Terms added or changed by whoever made this copy are not shown." };
      },
    };
    if (from.reviews.length) source.log = async () => ({ reviews: from.reviews });
    document.title = (from.name ? from.name + " \u00b7 " : "") + "Trawl offline copy";
    $("announce").textContent = "Offline copy ready. " + num(s.files) + " files, " + num(s.high) + " high sensitivity.";
    $("working").hidden = true;
    $("browser").hidden = false;
    const about = ["An offline copy of \u201c" + (from.name || "a listing") + "\u201d" + (when ? ", made on " + when : "") + ".",
      from.countries.length ? "Countries looked for: " + from.countries.join(", ") + "." : "",
      "Judged from file and folder names only. No file was opened. It holds every file name, so store it safely."].filter(Boolean).join(" ");
    explorer = Explorer.open($("browser"), source, {
      say,
      left: [el("span", { className: "brand" }, Visuals.folderArt([1, 1, 1, 0, 0]), "Trawl", el("small", { title: from.name }, from.name)),
        el("span", { className: "small" }, "Offline copy" + (when ? ", " + when : ""))],
      right: [
        el("button", { type: "button", onclick: () => say(about) }, "About this copy"),
        Explorer.menu("Download", "download", [
          ["Files here and below", () => download("files"), "CSV of this folder or search, without folders left out"],
          ["Folder summary", () => download("folders"), "CSV of every ticked folder. These hold file names, so store them safely."]]),
      ],
    });
  }

  async function download(kind) {
    say("");
    try {
      const blob = await ask("csv", { kind, filters: explorer.filters() });
      const a = el("a", { href: URL.createObjectURL(blob), download: "triage-" + kind + ".csv" });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    } catch (e) { if (e.message !== "Stopped") say(e.message); }
  }

  $("working-art").append(Visuals.folderArt([1, 1, 1, 0, 0]));
  if (!window.DecompressionStream) return fail("This browser is too old to open an offline copy. Use a current Chrome, Edge, Firefox or Safari.");
  let file = null;
  try { file = packed(); } catch { return fail("This offline copy is damaged. Ask for it to be made again."); }
  if (!file) return fail("This is the empty page that offline copies are made from. It holds no results.");
  worker = startWorker();
  worker.postMessage({ type: "load", file, rules: window.JEB_RULES, includeDeleted: false });
})();
