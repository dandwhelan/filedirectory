// Opens made-up files with docs/worker.js, sets a finding aside, and prints the report and the findings CSV, with and
// without chosen dates. tests/test_choices.py reads it.
// Usage: node worker_choices.js <repo> <file on disk>=<path in the collection> ...
const path = require("path"), fs = require("fs");
const [root, ...pairs] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
for (const name of ["patterns.js", "worker.js"]) require(path.join(root, "docs", name));
global.TRAWL_READ = {};
let id = 0;
const waiting = new Map();
const ask = (type, args) => new Promise((done, fail) => { waiting.set(++id, [done, fail]); global.onmessage({ data: { type, id, ...args } }); });
global.postMessage = async (data) => {
  if (data.type === "error") { console.error(data.message); process.exit(1); }
  if (data.id) { const [done, fail] = waiting.get(data.id); return data.error ? fail(new Error(data.error)) : done(data.result); }
  if (data.type !== "done") return;
  const { findings } = await ask("findings", {}), named = (name) => findings.find((f) => f.name === name), text = async (kind, args) => (await ask(kind, args)).text();
  const plain = await text("report", { name: "A case" });
  const { aside } = await ask("aside", { key: named("mimikatz.exe").key, on: true, why: "A <test> of ours" });
  const again = (await ask("findings", {})).aside, scope = { from: "2026-03-12", to: "2026-03-13", at: { [named("rclone.exe").id]: "2026-03-12 23:40:00" } };
  const out = { keys: findings.map((f) => f.key), aside, again, plain, report: await text("report", { name: "A case" }), dated: await text("report", { name: "A case", scope }), csv: await text("csv", { kind: "findings", filters: {}, scope }) };
  // As after a refresh: the choices go into a page that has none.
  const kept = await ask("choices", {});
  out.back = (await ask("aside", { key: named("mimikatz.exe").key, on: false })).aside;
  out.put = (await ask("choices", { aside: kept.aside })).aside;
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
};
window.JEB_WORKER();
const R = window.JEB_RULES;
global.onmessage({ data: { type: "load", files: pairs.map((p) => { const at = p.lastIndexOf("="); return { file: new File([fs.readFileSync(p.slice(0, at))], path.basename(p.slice(at + 1))), path: p.slice(at + 1) }; }), rules: R, includeDeleted: false } });
