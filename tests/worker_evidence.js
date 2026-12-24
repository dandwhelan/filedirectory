// Runs docs/worker.js in Node on a collection and prints what the Evidence page and Investigate would be
// given, as JSON. tests/test_evidence.py reads it. Everything in a collection here is made up.
// Usage: node worker_evidence.js <repo> story:<id> [folder to write its files to]
//        node worker_evidence.js <repo> files <file on disk>=<path in the collection> ...
//        node worker_evidence.js <repo> files @<a file with one such pair on each line>
const path = require("path"), fs = require("fs");
const [root, what, ...rest] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
// The readers in docs/evidence, handed to the worker as text, the way the page does it. TRAWL_READERS_FROM
// names a file of stand-ins to use in their place.
const evidence = path.join(root, "docs", "evidence");
if (process.env.TRAWL_READERS_FROM) require(path.resolve(process.env.TRAWL_READERS_FROM));
else for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js") && !f.endsWith(".make.js") && f !== "learn.js") require(path.join(evidence, f));
// The writers of made-up evidence, which the demo's collection uses when they are there.
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".make.js")) require(path.join(evidence, f));
// What opens Deflate64 and tar, handed over the same way.
require(path.join(root, "docs", "unpack.js"));
global.TRAWL_OPEN = new Function("return (" + window.TRAWL_UNPACK.toString() + ")()")();
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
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
    const evidence = await ask("evidence", {}), got = await ask("findings", {});
    const all = await ask("events", { from: 0, to: 4102444800, limit: 100000 });
    const csv = async (kind) => (await (await ask("csv", { kind, filters: {} })).text()).replace(/^\ufeff/, "").split("\r\n").filter(Boolean);
    process.stdout.write(JSON.stringify({ summary: data.summary, evidence, has: got.evidence, changes: got.changes,
      findings: got.findings.map((f) => ({ rule: f.rule, folder: f.folder, name: f.name, when: f.when, first: f.first, gone: f.gone, source: f.source, log: f.log, ran: f.ran, binned: f.binned, said: f.said, event: f.event })),
      totals: got.totals, rules: got.catalogue.rules.map((r) => r.id),
      events: all, timeline: await csv("timeline"), list: await csv("findings"), report: await (await ask("report", { name: "A <made-up> case", learn: { prefetch: { name: "Prefetch", what: "w", where: "C:\\Windows\\Prefetch", look: "l", cannot: "c", more: [["PECmd", "https://example.com/pecmd"], ["bad", "javascript:alert(1)"]] } } })).text() }));
    process.exit(0);
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
(async () => {
  let files;
  if (what.startsWith("story:")) {
    files = window.JEB_SAMPLE.collection(what.slice(6));
    if (rest[0]) for (const { file, path: as } of files) { const to = path.join(rest[0], as.replace(/[:*?"<>|]/g, "")); fs.mkdirSync(path.dirname(to), { recursive: true }); fs.writeFileSync(to, Buffer.from(await file.arrayBuffer())); }
  } else files = (rest.length === 1 && rest[0].startsWith("@") ? fs.readFileSync(rest[0].slice(1), "utf8").split(/\r?\n/).filter(Boolean) : rest).map((pair) => { const cut = pair.indexOf("="); return { file: new File([fs.readFileSync(pair.slice(0, cut))], path.basename(pair.slice(0, cut))), path: pair.slice(cut + 1) }; });
  global.onmessage({ data: { type: "load", files, rules, includeDeleted: false } });
})();
