// Runs docs/worker.js in Node on one listing and prints what Investigate would be given, as JSON.
// tests/test_artefacts.py compares it with the server's answer. Usage: node worker_findings.js <repo> <listing> <day>
const path = require("path"), fs = require("fs");
const [root, source, day] = process.argv.slice(2);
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
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const got = await ask("findings", {});
    const filters = { folder: 0, q: "", severity: "", rule: "", category: "", form: "", year: "", evidence: "", filetype: "", direct: false, opened: day + ".." + day };
    const opened = await ask("files", { filters, offset: 0, limit: 500 });
    const { checked } = await ask("check", { rule: got.findings[0].rule, on: true });
    process.stdout.write(JSON.stringify({ ...got, catalogue: got.catalogue.rules.length, files: data.summary.files, opened_files: opened.files.map((f) => f.name).sort(), checked: Object.keys(checked) }));
    process.exit(0);
  } catch (e) { stop(String(e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", file: new File([fs.readFileSync(source)], path.basename(source)), rules, includeDeleted: false } });
