// Opens made-up files with docs/worker.js in Node, the way the website does, and prints the files it found and what
// becomes of a saved review and of an offline copy, as JSON. tests/test_containers.py reads it.
// Usage: node worker_open.js <repo> <deleted: 0 or 1> <file on disk>=<path it was dropped with> ...
const path = require("path"), fs = require("fs");
const [root, deleted, ...pairs] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js", "unpack.js"]) require(path.join(root, "docs", name));
global.TRAWL_OPEN = new Function("return (" + window.TRAWL_UNPACK.toString() + ")()")();
global.TRAWL_READ = {};
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0, copied = null;
const waiting = new Map();
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { type, id, ...args } }); });
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const filters = { folder: 0, q: "", severity: "", rule: "", category: "", form: "", year: "", evidence: "", filetype: "", opened: "", level: "", direct: false };
    const { files } = await ask("files", { filters, offset: 0, limit: 1e5 });
    const out = { summary: data.summary, files: files.map((f) => [f.folder, f.name, f.size, f.modified, f.accessed, f.severity]).sort() };
    // A review is saved with a folder left out, loaded where nothing is chosen, and loaded as another listing's.
    const { folders } = await ask("folders", { parent: 0 });
    if (folders.length) {
      const state = async () => (await ask("folders", { parent: 0 })).folders[0].state, empty = () => ask("choices", { ticks: [] });
      await ask("tick", { seq: folders[0].seq, on: false });
      const saved = await (await ask("review", { name: "A share" })).text(), load = (text, sure) => ask("restore", { text, sure }).catch((e) => ({ refused: e.message }));
      await empty();
      out.review = { saved: JSON.parse(saved), empty: await state(), got: await load(saved), put: await state() };
      await empty();
      const r = JSON.parse(saved);
      r.listing.print++;
      Object.assign(r, { relevant: { 12: ["2026-03-12T10:00:00Z", "a note"] }, checked: { "tool-attack": "2026-03-12T10:00:00Z" } });
      out.review.other = await load(JSON.stringify(r));
      out.review.untouched = await state();
      out.review.sure = await load(JSON.stringify(r), true);
      out.review.spoiled = [await load("{"), await load("[]"), await load(JSON.stringify({ ...r, v: 2 }), true), await load(JSON.stringify({ ...r, ticks: [["x", 1], 5, null] }), true)];
    }
    // The offline copy: its results have no file name, and are opened as they are.
    if (copied) { process.stdout.write(JSON.stringify({ ...copied, copy: { summary: out.summary, files: out.files } })); process.stdout.write("", () => process.exit(0)); return; }
    copied = out;
    await ask("choices", { ticks: [] });
    const pack = await ask("pack", { name: "A share", countries: [] });
    global.onmessage({ data: { type: "load", file: new Blob([Buffer.from(await pack.data.text(), "base64")]), rules, includeDeleted: false } });
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
const files = pairs.map((pair) => { const cut = pair.indexOf("="); return { file: new File([fs.readFileSync(pair.slice(0, cut))], path.posix.basename(pair.slice(cut + 1))), path: pair.slice(cut + 1) }; });
global.onmessage({ data: { type: "load", files, rules, includeDeleted: deleted === "1" } });
