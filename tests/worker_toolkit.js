// Runs docs/worker.js in Node on a made-up break-in and prints what the Toolkit would be given, as JSON.
// tests/test_toolkit.py reads it. Usage: node worker_toolkit.js <repo> <story id>
const path = require("path"), fs = require("fs");
const [root, story] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js", "sample.js"]) require(path.join(root, "docs", name));
const evidence = path.join(root, "docs", "evidence");
for (const f of fs.readdirSync(evidence).sort()) if (f.endsWith(".js")) require(path.join(evidence, f));
global.TRAWL_READ = {};
for (const [kind, reader] of Object.entries(window.TRAWL_READERS || {})) global.TRAWL_READ[kind] = new Function("return (" + reader.toString() + ")()")();
const R = window.JEB_RULES, on = new Set(R.defaultRegions), keep = (x) => !x.region || on.has(x.region);
const rules = { ...R, patterns: R.patterns.filter(keep), detectors: R.detectors.filter(keep), folderDetectors: R.folderDetectors.filter(keep) };
let id = 0;
const waiting = new Map();
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { ...args, type, id } }); });
const stop = (message) => { console.error(message); process.exit(1); };
global.postMessage = async (data) => {
  if (data.type === "error") stop(data.message);
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  try {
    const kit = await ask("toolkit", {}), tools = {}, opened = {};
    for (const t of kit.tools) if (t.n) tools[t.id] = await ask("tool", { tool: t.id, limit: 50 });
    // Every collected file that says it can be opened, the first of each kind.
    const all = await ask("tool", { tool: "collected", limit: 2000 }), kinds = new Set();
    for (const row of all.rows) {
      const kind = row.cells[1] + (/registry/i.test(row.cells[1]) ? row.cells[0] : "");
      if (!row.open || kinds.has(kind)) continue;
      kinds.add(kind);
      const v = await ask("look", { path: row.open });
      opened[row.open] = { kind: v.kind, title: v.title, total: v.total, rows: v.rows.length, branches: (v.branches || []).length, text: (v.text || "").length, notes: v.notes, columns: v.columns.map((c) => c.type) };
    }
    const what = tools.browser ? tools.browser.filters.find((f) => f.id === "kind").options[0].value : "";
    const day = tools.prefetch.rows[0].cells[0], from = day - day % 86400;
    process.stdout.write(JSON.stringify({ ready: kit.ready, days: kit.days, tools: kit.tools, views: tools, opened,
      asked: { filtered: await ask("tool", { tool: "browser", filters: { kind: [what] } }), searched: await ask("tool", { tool: "prefetch", q: "chisel" }), day: await ask("tool", { tool: "prefetch", from, to: from + 86399 }),
        up: await ask("tool", { tool: "journal", sort: "t", desc: false, limit: 5 }), page: await ask("tool", { tool: "journal", offset: 5, limit: 5 }) },
      secret: await ask("look", { path: "C/no/such" }).then(() => "opened", (e) => e.message) }));
    process.exit(0);
  } catch (e) { stop(String(e && e.stack || e)); }
};
window.JEB_WORKER();
global.onmessage({ data: { type: "load", files: window.JEB_SAMPLE.collection(story), rules, includeDeleted: false } });
