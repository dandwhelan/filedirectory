// Opens made-up files with docs/worker.js, marks findings, and prints the report and the findings CSV, with and
// without chosen dates. Then it saves a review and puts it back, whole and spoiled. tests/test_choices.py reads it.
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
  const { aside } = await ask("mark", { key: named("mimikatz.exe").key, as: "aside", why: "A <test> of ours" });
  const again = (await ask("findings", {})).aside, scope = { from: "2026-03-12", to: "2026-03-13", at: { [named("rclone.exe").id]: "2026-03-12 23:40:00" } };
  const out = { keys: findings.map((f) => f.key), aside, again, plain, report: await text("report", { name: "A case" }), dated: await text("report", { name: "A case", scope }), csv: await text("csv", { kind: "findings", filters: {}, scope }) };
  // As after a refresh: the choices go into a page that has none.
  const kept = await ask("choices", {});
  out.back = (await ask("mark", { key: named("mimikatz.exe").key, as: "" })).aside;
  out.put = (await ask("choices", { aside: kept.aside })).aside;

  // Relevant takes the place of not relevant, and comes first in the report, whatever its dates.
  const marks = async () => { const { relevant, aside } = await ask("choices", {}); return { relevant, aside }; }, key = named("mimikatz.exe").key, other = named("rclone.exe").key;
  out.relevant = await ask("mark", { key, as: "relevant", why: " Run <after> the sign-in " });
  out.kept = await text("report", { name: "A case", scope });
  out.keptCsv = await text("csv", { kind: "findings", filters: {}, scope });

  // A review: saved, then loaded into the same listing with nothing chosen.
  await ask("mark", { key: other, as: "aside", why: "Ours" });
  await ask("check", { rule: named("rclone.exe").rule, on: true });
  await ask("tick", { seq: 1, on: false });
  const saved = await text("review", { name: "A case", dates: { from: "2026-03-12", to: "" } }), review = JSON.parse(saved);
  const empty = () => ask("choices", { ticks: [], checked: {}, relevant: {}, aside: {} }), load = (r, sure) => ask("restore", { text: typeof r === "string" ? r : JSON.stringify(r), sure }).catch((e) => ({ error: e.message }));
  out.saved = saved;
  out.before = await ask("choices", {});
  await empty();
  out.loaded = await load(saved);
  out.after = await ask("choices", {});

  // From another listing: described first, and put on only when asked.
  const strange = { ...review, listing: { name: "Another", files: 9, print: 1 }, relevant: { [key]: review.relevant[key], 42: ["2026-03-01T00:00:00Z", "Not here"] } };
  await empty();
  out.other = await load(strange);
  out.untouched = await marks();
  out.sure = await load(strange, true);
  out.more = await load({ ...review, listing: { ...review.listing, print: 1 } }); // more evidence was added: every mark still fits

  // For the same finding, the later mark stays.
  await empty();
  await ask("choices", { relevant: { [key]: ["2030-01-01T00:00:00Z", "Mine, later"] }, aside: { [other]: ["2020-01-01T00:00:00Z", "Mine, earlier"] } });
  await load(saved);
  out.merged = await marks();

  // Files that are not one, and one with rubbish in it.
  await empty();
  out.bad = [];
  for (const r of ["", "{", "[]", "null", "FullName,Length", { what: "Something else", v: 1 }, { ...review, v: 2 }]) out.bad.push((await load(r)).error);
  out.rubbish = await load({ ...review, ticks: [["a", true], 5, null, [1e99, true]], checked: { nothing: review.saved, [named("rclone.exe").rule]: [review.saved] }, aside: { [other]: [[review.saved], "x"], [named("psexec.exe").key]: ["2026-99-99T10:00:00Z", "x"] }, dates: { from: "<b>", to: 7 },
    relevant: { "<b>": [review.saved, "x"], "-1": [review.saved, "x"], ["__proto__"]: [review.saved, "x"], [other]: ["now", "x"], [key]: [review.saved, "y".repeat(900)] } });
  await text("report", { name: "A case" }); // still made
  out.clean = await ask("choices", {});
  out.dates = [];
  for (const dates of [{ from: "2026-05-01", to: "2026-04-01" }, { from: "2026-13-01", to: "" }, { from: ["2026-05-01"], to: "2026-06-01" }]) out.dates.push((await load({ ...review, dates })).dates);
  process.stdout.write(JSON.stringify(out));
  process.exit(0);
};
window.JEB_WORKER();
const R = window.JEB_RULES;
global.onmessage({ data: { type: "load", files: pairs.map((p) => { const at = p.lastIndexOf("="); return { file: new File([fs.readFileSync(p.slice(0, at))], path.basename(p.slice(at + 1))), path: p.slice(at + 1) }; }), rules: R, includeDeleted: false } });
