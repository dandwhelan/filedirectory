"use strict";
// Plain script, no build step. File names are untrusted: they only ever reach
// the page through textContent.
const $ = (id) => document.getElementById(id);
const num = (n) => Number(n || 0).toLocaleString("en-GB");
const size = (b) => b >= 1e9 ? (b / 1e9).toFixed(1) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : num(Math.ceil((b || 0) / 1e3)) + " KB";
const DECISIONS = { personal_data: "Personal data likely", no_personal_data: "No personal data expected", needs_content_check: "Needs a content check" };
const EVIDENCE = { name: "File name", folder: "Folder name", both: "File and folder name" };
const PAGE = 100;
let id = null, sum = null, tab = "tree", ticks = {}, maxUpload = 0, offset = 0, folder = null, picked = null, turn = 0, reviewerName = "";

function el(tag, props = {}, ...kids) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids.filter((k) => k !== null && k !== undefined).map((k) => k instanceof Node ? k : String(k)));
  return node;
}
function say(text) { $("message").textContent = text || ""; $("message").hidden = !text; }
async function call(url, options) {
  const r = await fetch(url, options);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || "Request failed (" + r.status + ")");
  return data;
}
const query = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v !== null && v !== undefined)).toString();
const api = (action, o = {}) => call(`/api/listing/${id}/${action}?` + query({ status: $("status").value, ...o }));
const guard = (fn) => async (...a) => { try { say(""); await fn(...a); } catch (e) { say(e.message); } };
const severity = (s) => el("span", { className: "s" + s }, sum.severity_names[s]);
const verdict = (r) => r ? el("span", { className: "tick" }, DECISIONS[r.decision] + (r.inherited ? " (from parent)" : "")) : "";

async function loadListings(select) {
  const { listings, max_upload_bytes } = await call("/api/listings");
  maxUpload = max_upload_bytes;
  $("limit").textContent = `Largest upload: ${size(maxUpload)}. There is no set limit on the number of files.`;
  $("listing").replaceChildren(...listings.map((l) => el("option", { value: l.id }, l.name)));
  showImport(!listings.length);
  $("close-import").hidden = !listings.length;
  if (!listings.length) return;
  if (select) $("listing").value = select;
  await openListing();
}
function showImport(on) { $("import").hidden = !on; $("content").hidden = on; }
async function openListing() {
  showImport(false);
  id = $("listing").value;
  folder = picked = null;
  const all = await call(`/api/listing/${id}/summary`);
  const options = [el("option", { value: "" }, "All files")];
  const has = new Set(all.statuses.map((s) => s.status));
  if (has.has(1) || has.has(2)) options.push(el("option", { value: "1,2" }, "Copied and probably copied"));
  if (has.size > 1) for (const s of all.statuses) options.push(el("option", { value: s.status }, `${all.status_names[s.status]} (${num(s.files)})`));
  $("status").replaceChildren(...options);
  if (has.has(1) || has.has(2)) $("status").value = "1,2";
  await refresh();
}
async function refresh() {
  await totals();
  offset = 0;
  await show(tab);
}
async function totals() {
  sum = await api("summary");
  const by = {};
  let files = 0, bytes = 0;
  for (const s of sum.severities) { by[s.severity] = s; files += s.files; bytes += s.bytes; }
  ticks = sum.ticks;
  const custom = Object.keys(ticks).length > 0;
  $("ticked").hidden = !custom;
  $("ticked").firstElementChild.textContent = "Showing ticked folders only.";
  $("tick-copied").hidden = $("status").options.length < 2;
  const tile = (label, value, cls = "") => el("div", { className: "tile" }, el("b", { className: cls }, value), el("span", {}, label));
  $("tiles").replaceChildren(tile("Files", num(files)), tile("Size", size(bytes)),
    ...[3, 2, 1, 0, -1].map((s) => tile(sum.severity_names[s], num(by[s]?.files), "s" + s)));
  const rules = new Map();
  for (const r of sum.rules) {
    if (!r.rule) continue;
    const row = rules.get(r.rule) || { ...r, files: 0, bytes: 0, folderOnly: 0 };
    row.files += r.files; row.bytes += r.bytes;
    if (r.evidence === "folder") row.folderOnly += r.files;
    rules.set(r.rule, row);
  }
  const sorted = [...rules.values()].sort((a, b) => b.severity - a.severity || b.files - a.files);
  $("types").replaceChildren(...sorted.map((r) => el("tr", {},
    el("td", {}, el("button", { className: "link", onclick: () => showFiles({ rule: r.rule }) }, r.rule), el("small", {}, r.category)),
    el("td", {}, severity(r.severity)), el("td", { className: "n" }, num(r.files)), el("td", { className: "n" }, size(r.bytes)),
    el("td", { className: "n" }, num(r.files - r.folderOnly)), el("td", { className: "n" }, num(r.folderOnly)))));
  const keep = $("f-rule").value;
  $("f-rule").replaceChildren(el("option", { value: "" }, "All"), ...sorted.map((r) => el("option", { value: r.rule }, r.rule)));
  $("f-rule").value = rules.has(keep) ? keep : "";
  const l = sum.listing;
  $("source").textContent = `Source: ${l.source_file}. SHA-256 ${l.source_sha256}. Imported ${l.imported_at}. Terms applied ${l.scanned_at}.`;
  $("dl-folders").href = `/api/listing/${id}/export.csv?` + query({ kind: "folders", status: $("status").value });
  $("dl-reviews").href = `/api/listing/${id}/export.csv?kind=reviews`;
}
async function show(name) {
  tab = name;
  for (const b of document.querySelectorAll("[data-tab]")) {
    b.setAttribute("aria-selected", b.dataset.tab === name);
    $("tab-" + b.dataset.tab).hidden = b.dataset.tab !== name;
  }
  fileLink();
  if (name === "tree") { await branch($("tree"), 0); review(); }
  if (name === "hot") await hot();
  if (name === "files") await files();
  if (name === "log") {
    const { reviews } = await api("reviews");
    $("log").replaceChildren(...(reviews.length ? reviews.map((r) => el("tr", {}, el("td", {}, r.path || "(whole listing)"),
      el("td", {}, DECISIONS[r.decision] || "Cleared"), el("td", {}, r.note), el("td", {}, r.reviewer), el("td", {}, r.reviewed_at)))
      : [el("tr", {}, el("td", { colSpan: 5 }, "No folders have been reviewed yet."))]));
  }
}
// A folder follows the closest folder above it that has its own tick.
function ticked(path) {
  for (;;) {
    if (path in ticks) return ticks[path];
    if (!path) return true;
    path = path.includes("\\") ? path.slice(0, path.lastIndexOf("\\")) : "";
  }
}
function paintTicks() {
  for (const box of document.querySelectorAll("#tree input")) {
    const path = box.dataset.path, on = ticked(path);
    box.checked = on;
    box.indeterminate = Object.entries(ticks).some(([p, v]) => v !== on && p.startsWith(path + "\\"));
    box.closest(".row").classList.toggle("off", !on && !box.indeterminate);
  }
}
async function saveTicks(body) {
  // One save at a time, so quick clicks cannot arrive out of order.
  const controls = document.querySelectorAll("#tree input, #tick-all, #tick-none, #tick-copied, #tick-reset");
  controls.forEach((c) => { c.disabled = true; });
  $("tick-message").textContent = "Updating";
  try {
    ({ ticks } = await call(`/api/listing/${id}/ticks`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }));
    offset = 0;
    await totals();
    if (tab !== "tree") await show(tab);
  } finally {
    controls.forEach((c) => { c.disabled = false; });
    $("tick-message").textContent = "";
    paintTicks();
  }
}
function tick(path, on) {
  const next = Object.fromEntries(Object.entries(ticks).filter(([p]) => p !== path && !p.startsWith(path + "\\")));
  ticks = next;
  if (ticked(path) !== on) next[path] = on;
  return saveTicks({ ticks: next });
}
async function branch(list, parent) {
  const { folders } = await api("folders", { parent });
  list.replaceChildren(...folders.map((f) => {
    const kids = el("ul", { hidden: true });
    const twist = el("button", { className: "twist", ariaLabel: "Open " + f.name, ariaExpanded: "false" }, f.has_children ? "\u25B8" : "");
    twist.disabled = !f.has_children;
    twist.onclick = guard(async () => {
      if (!kids.childElementCount) await branch(kids, f.seq);
      kids.hidden = !kids.hidden;
      twist.textContent = kids.hidden ? "\u25B8" : "\u25BE";
      twist.ariaExpanded = String(!kids.hidden);
    });
    const box = el("input", { type: "checkbox", ariaLabel: "Include " + f.name });
    box.dataset.path = f.path;
    box.onchange = guard(() => tick(f.path, box.checked));
    const mark = el("span", {}, verdict(f.review));
    const row = el("div", { className: "row" },
      el("span", {}, twist, box, el("button", { className: "link", onclick: () => {
        document.querySelector(".row.on")?.classList.remove("on");
        row.classList.add("on"); picked = { ...f, mark }; review();
      } }, f.name), " ", mark),
      el("span", {}, size(f.bytes)), el("span", {}, num(f.files)),
      ...[3, 2, 1].map((s) => el("span", { className: f.severity[s] ? "s" + s : "" }, num(f.severity[s]))));
    return el("li", {}, row, kids);
  }));
  paintTicks();
}
function review() {
  const box = $("review");
  if (!picked || !picked.mark?.isConnected) picked = null;
  if (!picked) return box.replaceChildren(el("p", {}, "Pick a folder name to see what is in it or record a decision."));
  const f = picked;
  const decision = el("select", {}, el("option", { value: "" }, "No decision"), ...Object.entries(DECISIONS).map(([v, t]) => el("option", { value: v }, t)));
  const inside = el("div", {}, "Loading files");
  guard(async () => {
    const data = await api("files", { folder: f.seq, direct: 1, limit: 100 });
    inside.replaceChildren(
      el("ul", { className: "inside" }, ...data.files.map((x) => el("li", {}, x.name, el("small", {}, x.rule || sum.severity_names[x.severity])))),
      data.files.length ? "" : el("p", { className: "small" }, "No files directly in this folder."),
      data.has_more ? el("p", { className: "small" }, "Showing the first 100.") : "",
      ticked(f.path) ? el("button", { onclick: () => showFiles({ folder: f }) }, "See all, with subfolders") : "");
  })();
  const reviewer = el("input", { value: reviewerName, maxLength: 100 });
  const note = el("textarea", { rows: 3, maxLength: 2000, value: f.review && !f.review.inherited ? f.review.note : "" });
  if (f.review && !f.review.inherited) decision.value = f.review.decision;
  box.replaceChildren(el("h2", {}, f.name), el("p", { className: "small" }, f.path),
    el("p", {}, `${num(f.files)} files, ${size(f.bytes)}`),
    inside,
    el("label", {}, "Decision", decision), el("label", {}, "Reviewer", reviewer), el("label", {}, "Note", note),
    el("button", { onclick: guard(async () => {
      await call(`/api/listing/${id}/review`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: f.path, decision: decision.value, reviewer: reviewer.value, note: note.value }) });
      reviewerName = reviewer.value;
      f.review = decision.value ? { decision: decision.value, note: note.value, inherited: false } : null;
      f.mark.replaceChildren(verdict(f.review));
      saved.textContent = "Saved. Subfolders follow this unless they have their own decision.";
    }) }, "Save decision"));
  const saved = el("p", { className: "small", role: "status" });
  box.append(saved);
}
async function hot() {
  const { folders } = await api("hot-folders", { severity: $("hot-severity").value });
  $("hot").replaceChildren(...folders.map((f) => el("tr", {},
    el("td", {}, el("button", { className: "link", onclick: () => showFiles({ folder: f, severity: $("hot-severity").value }) }, f.path || "(top level)")),
    el("td", { className: "n" }, num(f.files)), el("td", { className: "n" }, num(f.by_name)),
    el("td", {}, (f.rules || "").replaceAll(",", ", ")), el("td", {}, verdict(f.review)))));
}
const fileQuery = () => ({ folder: folder?.seq, q: $("q").value.trim(), severity: $("f-severity").value, rule: $("f-rule").value, evidence: $("f-evidence").value });
function fileLink() { $("dl-files").href = `/api/listing/${id}/export.csv?` + query({ kind: "files", status: $("status").value, ...fileQuery() }); }
function showFiles(o) {
  folder = o.folder || null; offset = 0;
  $("q").value = ""; $("f-severity").value = o.severity || ""; $("f-rule").value = o.rule || ""; $("f-evidence").value = "";
  guard(show)("files");
}
async function files() {
  const mine = ++turn;
  fileLink();
  $("scope").hidden = !folder;
  $("scope").replaceChildren("Inside: " + (folder?.path || ""), " ", el("button", { onclick: () => { folder = null; offset = 0; guard(files)(); } }, "Show all folders"));
  const data = await api("files", { ...fileQuery(), offset, limit: PAGE });
  if (mine !== turn) return; // a newer search has started
  $("files").replaceChildren(...(data.files.length ? data.files.map((f) => el("tr", {},
    el("td", {}, f.name, el("small", {}, f.folder)),
    el("td", {}, f.rule || sum.severity_names[f.severity], f.rule ? el("small", {}, severity(f.severity)) : "", f.also ? el("small", {}, "Also: " + f.also) : ""),
    el("td", {}, f.term, f.evidence ? el("small", {}, EVIDENCE[f.evidence]) : ""),
    el("td", { className: "n" }, size(f.size)), el("td", {}, f.modified), el("td", {}, sum.status_names[f.status])))
    : [el("tr", {}, el("td", { colSpan: 6 }, "No files match."))]));
  $("prev").disabled = !offset; $("next").disabled = !data.has_more;
  $("page").textContent = data.files.length ? `Files ${num(offset + 1)} to ${num(offset + data.files.length)}` : "";
}

$("listing").onchange = guard(openListing);
$("status").onchange = guard(refresh);
$("hot-severity").onchange = guard(hot);
for (const b of document.querySelectorAll("[data-tab]")) b.onclick = () => guard(show)(b.dataset.tab);
$("filters").onsubmit = (e) => { e.preventDefault(); offset = 0; guard(files)(); };
$("clear").onclick = () => showFiles({});
$("prev").onclick = () => { offset = Math.max(0, offset - PAGE); guard(files)(); };
$("next").onclick = () => { offset += PAGE; guard(files)(); };
$("rescan").onclick = guard(async () => {
  $("rescan").disabled = true; $("rescan").textContent = "Working. A large listing takes a minute or two.";
  try { await call(`/api/listing/${id}/rescan`, { method: "POST" }); await refresh(); }
  finally { $("rescan").disabled = false; $("rescan").textContent = "Re-apply search terms"; }
});
$("tick-all").onclick = $("tick-reset").onclick = guard(() => saveTicks({ ticks: {} }));
$("tick-none").onclick = guard(() => saveTicks({ ticks: { "": false } }));
$("tick-copied").onclick = guard(() => saveTicks({ only_copied: true }));
$("open-import").onclick = () => showImport(true);
$("close-import").onclick = () => showImport(false);
const commands = [...document.querySelectorAll("#import pre")];
for (const pre of commands) {
  if (pre.dataset.shell) pre.dataset.text = pre.textContent;
  const b = el("button", { type: "button" }, "Copy");
  b.onclick = async () => {
    try { await navigator.clipboard.writeText(pre.textContent); b.textContent = "Copied"; }
    catch { getSelection().selectAllChildren(pre); b.textContent = "Press Ctrl+C"; }
    setTimeout(() => { b.textContent = "Copy"; }, 2000);
  };
  pre.after(b);
}
$("target").oninput = () => {
  // Characters Windows does not allow in a path, plus % which cmd expands.
  const folder = $("target").value.trim(), bad = !folder || /["<>|?*%]/.test(folder);
  $("target-message").textContent = bad ? "Enter a folder such as D:\\Share. It cannot contain \" < > | ? * or %." : "";
  if (bad) return;
  // A closing backslash would escape the quote in cmd; "D:\\." means the same drive root.
  const cmd = folder.endsWith("\\") ? folder + "." : folder;
  for (const pre of commands) if (pre.dataset.shell) pre.textContent = pre.dataset.text.replace("{folder}", () => pre.dataset.shell === "ps" ? folder.replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&") : cmd);
};
$("target").oninput();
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
    $("import-message").textContent = `Imported ${num(r.files)} files from ${r.format}.`;
    tab = "tree";
    await loadListings(r.id);
    $("import-form").reset();
    $("import-message").textContent = "";
  } catch (err) { $("import-message").textContent = err.message; }
  finally { $("do-import").disabled = false; }
};
guard(loadListings)();
