// Runs docs/worker.js in Node on one listing and prints what the file browser would be given with
// the confidence bar at each of the levels asked for, as JSON. tests/test_confidence.py compares it
// with the server's answers. Usage: node worker_confidence.js <repo> <listing> <bar,bar,...>
// With "copy" in place of the levels, the listing is an offline copy's lines: the bar is left where
// the copy opens, and "lines" is the same copy written out again.
const path = require("path"), fs = require("fs");
const [root, source, bars] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
require(path.join(root, "docs/patterns.js"));
require(path.join(root, "docs/worker.js"));
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0;
const waiting = new Map();
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { type, id, ...args } }); });
const stop = (message) => { console.error(message); process.exit(1); };
const none = { folder: 0, q: "", severity: "", rule: "", category: "", form: "", year: "", evidence: "", filetype: "", opened: "", level: "", direct: false };
const row = (f) => [f.folder, f.name, f.severity, f.rule, f.category, f.evidence, f.term, f.also, f.confidence, f.why, f.below];
const all = async (filters) => (await ask("files", { filters: { ...none, ...filters }, offset: 0, limit: 1e6 })).files.map(row).sort();
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const out = {};
    for (const level of bars === "copy" ? [(await ask("bar", {})).bar] : bars.split(",").map(Number)) {
      const sure = await ask("bar", { level });
      const cells = await ask("cells", { folder: 0 });
      out[level] = { sure: { ready: sure.ready, bar: sure.bar, points: sure.points }, counts: (await ask("folders", { parent: 0 })).folder.counts,
        files: await all({}), under: await all({ level: "under" }), fair: await all({ level: "2" }), high: await all({ severity: 3 }),
        cells: cells.cells.sort(), likely: cells.likely, forms: cells.forms, hot: (await ask("hot", { folder: 0, severity: 3 })).folders.map((f) => [f.path, f.files, f.rules]),
        csv: (await (await ask("csv", { kind: "files", filters: none })).text()).split("\r\n").slice(1).filter(Boolean).sort() };
    }
    if (bars === "copy") {
      const again = await ask("pack", { name: data.summary.pack.name, countries: data.summary.pack.countries });
      const zipped = Buffer.from(await again.data.text(), "base64");
      out.lines = require("zlib").gunzipSync(zipped).toString("utf8").split("\n").filter(Boolean);
    }
    process.stdout.write(JSON.stringify(out));
    process.stdout.write("", () => process.exit(0));
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", file: new File([fs.readFileSync(source)], path.basename(source)), rules, includeDeleted: false } });
