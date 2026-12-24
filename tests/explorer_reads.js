// Runs the parts of web/explorer.js that read a finding's records, outside a browser. tests/test_choices.py has the cases.
// Usage: node explorer_reads.js <repo> < a JSON list of [function, ...arguments]
const path = require("path"), fs = require("fs"), root = process.argv[2];
global.window = {};
// All that both files ask of a page as they load.
global.document = { addEventListener() {}, createElement: () => ({ getContext: () => ({}) }) };
global.addEventListener = () => {};
require(path.join(root, "web", "visuals.js"));
require(path.join(root, "web", "explorer.js"));
const { reads } = window.Explorer, V = window.Visuals;
const say = (t) => (typeof t === "number" ? new Date(t).toISOString().slice(0, 19).replace("T", " ") : t === undefined ? "left out" : t);
const calls = { ...reads, placeOf: (f, dates) => say(reads.placeOf(f, reads.timesOf(f), reads.spanOf(dates))) };
process.stdout.write(JSON.stringify(JSON.parse(fs.readFileSync(0, "utf8")).map(([name, ...args]) => calls[name](...args))));
