"use strict";
// The local page: listings kept in SQLite by the Python server. The file
// browser itself is in explorer.js.
const $ = (id) => document.getElementById(id);
const { el, icon, num, size } = Visuals;
let maxUpload = 0, listings = [], listing = null, explorer = null, status = "", ticks = {}, confidence = 0;

let picker = null; // the list of listings in the header
let sayTimer = 0, held = false;
// What an import has to say is held, because the file browser clears this line at its first step.
function say(text, hold) {
  if (!text && held) return;
  clearTimeout(sayTimer);
  held = !!(text && hold);
  $("message").textContent = text || "";
  $("message").hidden = !text;
  if (text) sayTimer = setTimeout(() => { held = false; say(""); }, hold ? 30000 : 12000);
}
async function call(url, options) {
  const r = await fetch(url, options);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Request failed (" + r.status + ")");
  return data;
}
const query = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v !== null && v !== undefined && v !== false)
  .map(([k, v]) => [k, v === true ? "1" : v])).toString();
// Every question carries the status filter and where the confidence bar is.
const url = (action, o = {}) => `/api/listing/${listing.id}/${action}?` + query({ status, confidence: confidence || "", ...o });
const post = (action, body) => call(`/api/listing/${listing.id}/${action}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
const guard = (fn) => async (...a) => { try { say(""); return await fn(...a); } catch (e) { say(e.message); } };

// ------------------------------------------------------- what the browser needs

// A folder follows the closest folder above it that has its own tick.
function ticked(path) {
  for (;;) {
    if (path in ticks) return ticks[path];
    if (!path) return true;
    path = path.includes("\\") ? path.slice(0, path.lastIndexOf("\\")) : "";
  }
}
// One save at a time, so quick clicks cannot arrive out of order.
let saving = Promise.resolve();
function save(change) {
  const mine = opening;
  const next = saving.then(async () => {
    if (mine !== opening) return; // another listing has been opened
    const saved = await post("ticks", change());
    if (mine === opening) ticks = saved.ticks;
  });
  saving = next.catch(() => {});
  return next;
}
function sourceFor(names, copied) {
  return {
    folders: (o) => call(url("folders", o)),
    map: (o) => call(url("map", o)),
    cells: (o) => call(url("cells", o)),
    hot: (o) => call(url("hot-folders", o)),
    files: async (o) => {
      const data = await call(url("files", o));
      for (const f of data.files) f.status = names[f.status];
      return data;
    },
    log: () => call(url("reviews")),
    index: async () => ({ ...await call("/api/label-index"), note: "These are the search terms as they are set now. After a change, use Re-apply search terms in the More menu to update this listing." }),
    review: (o) => post("review", o),
    findings: () => call(`/api/listing/${listing.id}/findings`),
    learn: window.TRAWL_LEARN || {},
    check: (o) => post("check", o),
    mark: (o) => post("mark", o),
    // The confidence bar: with a number it is moved there. It is kept for as long as the listing is open.
    bar: async (level) => {
      if (level === undefined) return call(url("confidence"));
      const answer = await call(url("confidence", { confidence: level || "" }));
      confidence = answer.bar;
      return answer;
    },
    ticked: () => Object.keys(ticks).length > 0,
    tick: (f, on) => save(() => {
      ticks = Object.fromEntries(Object.entries(ticks).filter(([p]) => p !== f.path && !(f.path ? p.startsWith(f.path + "\\") : true)));
      if (ticked(f.path) !== on) ticks[f.path] = on;
      return { ticks };
    }),
    tickAll: (on) => save(() => ({ ticks: on ? {} : { "": false } })),
    onlyCopied: copied ? () => save(() => ({ only_copied: true })) : null,
  };
}

let opening = 0;
async function openListing(id) {
  const mine = ++opening;
  explorer?.close();
  listing = listings.find((l) => l.id === Number(id)) || listings[0];
  status = "";
  confidence = 0;
  const all = await call(url("summary"));
  if (mine !== opening) return;
  ticks = all.ticks;
  const has = new Set(all.statuses.map((s) => s.status)), copied = has.has(1) || has.has(2);
  if (copied) status = "1,2";
  const show = el("select", { onchange: () => { status = show.value; explorer.refresh(); } }, el("option", { value: "" }, "All files"),
    ...(copied ? [el("option", { value: "1,2" }, "Copied and probably copied")] : []),
    ...(has.size > 1 ? all.statuses.map((s) => el("option", { value: s.status }, `${all.status_names[s.status]} (${num(s.files)})`)) : []));
  show.value = status;
  const which = el("select", { onchange: guard(() => openListing(which.value)) }, ...listings.map((l) => el("option", { value: l.id }, l.name)));
  which.value = listing.id;
  picker = which;
  const save = (kind, o = {}) => { location.href = url("export.csv", { kind, ...o }); };
  $("start").hidden = true;
  $("browser").hidden = false;
  const l = all.listing;
  explorer = Explorer.open($("browser"), sourceFor(all.status_names, copied), {
    say,
    left: [el("span", { className: "brand" }, Visuals.folderArt([1, 1, 1, 0, 0]), "Trawl"), el("label", {}, "Listing", which), has.size > 1 || copied ? el("label", {}, "Show", show) : ""],
    clear: showSpace,
    right: [
      el("button", { type: "button", onclick: showImport }, icon("add"), "Import"),
      Explorer.menu("Download", "download", [
        ["Files here and below", () => save("files", explorer.filters()), "CSV of this folder or search, without folders left out"],
        ["Folder summary", () => save("folders"), "CSV of every ticked folder"],
        ["Review log", () => save("reviews"), "CSV of every decision"],
        ["Offline copy", () => { location.href = url("package.html"); },
          "One HTML file with this view and its decisions inside, to open without the server. It holds every file name."]]),
      Explorer.menu("More", "more", [
        ["Re-apply search terms", guard(rescan), "After changing the terms. A large listing takes a minute or two."],
        ["Search terms", "/settings"], ["JSON exports", "/"],
        ["About this listing", () => say(`${l.source_file}. SHA-256 ${l.source_sha256}. Imported ${l.imported_at}. Terms applied ${l.scanned_at}.`)]]),
    ],
  });
}
async function rescan() {
  $("browser").classList.add("busy");
  say("Re-applying the search terms. A large listing takes a minute or two.");
  try { await call(`/api/listing/${listing.id}/rescan`, { method: "POST" }); await explorer.refresh(); say("Search terms applied."); }
  finally { $("browser").classList.remove("busy"); }
}

// ----------------------------------------------------------------- clearing up

// What is kept on this computer. Each thing is deleted on its own or all at once, and each asks once more first.
async function showSpace() {
  let asked = "", busy = false, said = "";
  const box = el("dialog", { className: "story space" });
  box.addEventListener("close", () => box.remove());
  box.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
  const remove = async (path, words) => {
    busy = true;
    said = "Deleting.";
    draw();
    try {
      const before = now.database + now.uploads.bytes;
      now = await call(path, { method: "DELETE" });
      const freed = before - now.database - now.uploads.bytes;
      said = words + (freed > 0 ? ` ${size(freed)} freed.` : "") + (now.shrunk ? "" : " The database was in use, so its space will be used again and not given back yet.");
      await dropped(now.listings);
    } catch (e) { said = e.message; }
    busy = false;
    asked = "";
    draw();
  };
  const row = (id, name, about, path, words) => el("li", {}, el("span", {}, el("b", {}, name), el("small", {}, asked === id ? "This cannot be undone." : about)),
    el("div", { className: "review-buttons" }, ...(asked === id
      ? [el("button", { type: "button", className: "danger", disabled: busy, onclick: () => remove(path, words) }, "Delete for good"), el("button", { type: "button", disabled: busy, onclick: () => ask("") }, "Keep")]
      : [el("button", { type: "button", disabled: busy, ariaLabel: "Delete " + name, onclick: () => ask(id) }, "Delete")])));
  const ask = (id) => { asked = id; said = ""; draw(); (box.querySelector(".danger + button") || box.querySelector("button"))?.focus(); };
  const files = (n) => num(n) + (n === 1 ? " file" : " files");
  function draw() {
    const l = now.listings, u = now.uploads, x = now.exports;
    box.replaceChildren(el("h2", {}, "What Trawl keeps on this computer"),
      el("p", {}, "A zip is read as it is and not unpacked to disk. What stays is one database: names, sizes and dates, and what you decided. It takes ", el("b", {}, size(now.database)), "."),
      el("p", { className: "small path" }, now.where),
      el("ol", {}, ...l.map((one) => row("l" + one.id, one.name, `${files(one.files)}, imported ${one.imported_at.slice(0, 10)}`, "/api/listing/" + one.id, `${one.name} is deleted.`)),
        u.count ? row("uploads", "Uploads that were cut off", `${files(u.count)}, ${size(u.bytes)}`, "/api/space/uploads", "The cut-off uploads are deleted.") : "",
        l.length + (u.count ? 1 : 0) > 1 ? row("all", "Everything above", "Every listing, with its ticks, marks, notes and decisions", "/api/space", "Every listing is deleted.") : "",
        l.length || u.count ? "" : el("li", {}, el("span", {}, "No listings are kept."))),
      el("p", {}, "Deleting a listing also deletes its review log. If you need a record, first choose Download, then Review log. Your search terms are kept."),
      el("p", {}, ...(x.count ? [`JSON exports take ${size(x.bytes)} more, and are deleted on `, el("a", { href: "/" }, "their own page"), ". "] : []), "The file you imported, a collector's zip and anything you downloaded are ordinary files. Trawl does not touch them."),
      el("p", { role: "status" }, said),
      el("div", { className: "review-buttons" }, el("button", { type: "button", disabled: busy, onclick: () => box.close() }, "Close")));
  }
  let now = await call("/api/space");
  draw();
  document.body.append(box);
  box.showModal();
}
// Take deleted listings off the page. The open one stays open unless it was deleted.
async function dropped(left) {
  listings = left;
  for (const o of [...(picker?.options || [])]) if (!left.some((l) => String(l.id) === o.value)) o.remove();
  if (listing && left.some((l) => l.id === listing.id)) return;
  if (left.length) return load(left[0].id);
  opening++;
  explorer?.close();
  explorer = listing = null;
  $("browser").replaceChildren();
  showImport();
}
$("space").onclick = guard(showSpace);

// ------------------------------------------------------------------- importing

function showImport() {
  $("start").hidden = false;
  $("browser").hidden = true;
  $("close-import").hidden = !listings.length;
}
$("close-import").onclick = () => { $("start").hidden = true; $("browser").hidden = false; };
$("file").onchange = () => { if (!$("name").value && $("file").files[0]) $("name").value = $("file").files[0].name.replace(/\.[^.]+$/, ""); };
$("import-form").onsubmit = async (e) => {
  e.preventDefault();
  const file = $("file").files[0];
  if (file.size > maxUpload) {
    $("import-message").textContent = `That file is ${size(file.size)}. The largest upload is ${size(maxUpload)}. Zip it, or use import_listing.py.`;
    return;
  }
  $("do-import").disabled = true;
  $("import-message").textContent = "Importing. A large listing takes a minute or two.";
  try {
    const r = await call("/api/listings?" + query({ name: $("name").value, file: file.name }), { method: "POST", body: file });
    await load(r.id);
    $("import-form").reset();
    $("import-message").textContent = "";
    say((r.warnings || []).join(" "), true);
  } catch (err) { $("import-message").textContent = err.message; }
  finally { $("do-import").disabled = false; }
};
async function load(id) {
  const all = await call("/api/listings");
  listings = all.listings;
  maxUpload = all.max_upload_bytes;
  $("limit").textContent = `Largest upload: ${size(maxUpload)}. There is no set limit on the number of files.`;
  if (listings.length) await openListing(id); else showImport();
}
$("brand").prepend(Visuals.folderArt([1, 1, 1, 0, 0]));
Visuals.terminals($("ways"), { "Large or busy server": "Runs at low priority and notes any folder it could not read. The script is in this project's tools folder. Also here:" });
guard(load)();
