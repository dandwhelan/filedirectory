// Runs docs/evidence/srum.js in Node, built from its text the way the worker builds it, and prints JSON.
// tests/test_evidence_srum.py reads it. Every database it is given is made up.
// Usage: node evidence_srum.js <repo> read <file> [name]      what the reader gives the page
//        node evidence_srum.js <repo> few <file> <most>       the same, from a reader that keeps that many events, not 200,000
//        node evidence_srum.js <repo> look <file> <json>      what the viewer answers to each question in the JSON, a list; null when it opens nothing
//        node evidence_srum.js <repo> rows <file>             every row of every table, as tools/evidence/make_srum.py --rows writes them
//        node evidence_srum.js <repo> harm <file> <seed>      the file cut short and spoilt in many ways: it must never hang or crash
//        node evidence_srum.js <repo> make <json> <out> [ual|identity]
//                                                             docs/evidence/srum.make.js writes a database from the JSON (SRUM's, or one
//                                                             of User Access Logging's); prints how much room it has, or what it said
//                                                             when it would not
const path = require("path"), fs = require("fs");
const [root, what, file, extra, kind] = process.argv.slice(2);
if (Number(process.versions.node.split(".")[0]) < 20) process.exit(3);
global.window = {};
require(path.join(root, "docs", "evidence", "srum.js"));
const reader = new Function("return (" + window.TRAWL_READERS.srum.toString() + ")()")();
const print = (o) => process.stdout.write(JSON.stringify(o));
const hex = (bytes) => Buffer.from(bytes).toString("hex");

if (what === "make") {
  require(path.join(root, "docs", "evidence", "srum.make.js"));
  const maker = new Function("return (" + window.TRAWL_MAKERS.srum.toString() + ")()")();
  let made = null, said = "";
  try { made = maker[kind || "database"](JSON.parse(fs.readFileSync(file, "utf8"))); } catch (e) {
    if (!(e instanceof Error) || e.constructor !== Error) throw e;   // only a plain sentence is a refusal
    said = e.message;
  }
  if (made) fs.writeFileSync(extra, made);
  print({ room: maker.room, roles: maker.roles, size: made ? made.length : 0, said });
  process.exit(0);
}
const bytes = new Uint8Array(fs.readFileSync(file));
// A file named .mdb is one of User Access Logging's and keeps its name; any other is called SRUDB.dat.
const logged = /\.mdb$/i.test(file);
const name = (what === "read" && extra) || (logged ? path.basename(file) : "SRUDB.dat");
const folder = logged ? "Windows\\System32\\LogFiles\\Sum" : "Windows\\System32\\sru";
const where = { path: "C/" + folder.replace(/\\/g, "/") + "/" + name, folder, name, size: bytes.length, user: "", created: 0, modified: 0 };

if (what === "read") print(reader.read(bytes, where));

if (what === "look") {
  const opened = reader.look(bytes, where);
  print(opened && JSON.parse(fs.readFileSync(extra, "utf8")).map((ask) => opened.view(ask)));
}

if (what === "few") {
  const text = window.TRAWL_READERS.srum.toString(), less = text.replace("MOST_EVENTS = 200000", "MOST_EVENTS = " + Number(extra));
  if (less === text) throw new Error("The reader no longer says MOST_EVENTS = 200000.");
  print(new Function("return (" + less + ")()")().read(bytes, where));
}

if (what === "rows") {
  const db = reader.database(bytes), tables = {}, levels = {};
  const shown = (v, type) => (v === null ? null : Array.isArray(v) ? v.map((x) => shown(x, type)) : v instanceof Uint8Array ? hex(v) : type === 5 || type === 15 ? String(v) : v);
  for (const t of db.tables.values()) {
    if (t.name.startsWith("MSys")) continue;
    tables[t.name] = { columns: t.columns.map((c) => [c.name, c.type]), rows: db.rows(t).map((row) => row.map((v, i) => shown(v, t.columns[i].type))) };
    levels[t.name] = t.levels;
  }
  print({ page: db.pageSize, state: db.state, revision: db.revision, lost: db.lost, met: db.met, levels, tables });
}

if (what === "harm") {
  // A small generator with a seed, so a failure can be run again.
  let seed = Number(extra) || 1;
  const random = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 4294967296) * n); };
  const pageSize = reader.database(bytes).pageSize, tally = { tried: 0, read: 0, opened: 0, refused: 0, notOne: 0, slowest: 0, broke: [] };
  // Every way into the file, a few questions each: a view must come back whole.
  const right = (v, type) => (type === "time" || type === "size" || type === "number" ? v === "" || typeof v === "number" && Number.isFinite(v) || /^-?\d+$|^\d+ bytes?: |^(?:Yes|No)$/.test(v) : typeof v === "string" && !/undefined|NaN|\[object/.test(v));
  const open = (name, b) => {
    const opened = reader.look(b, where);
    if (!opened) return;
    const todo = [""], met = new Set();
    while (todo.length) {
      const at = todo.pop();
      if (met.has(at)) continue;
      met.add(at);
      const v = opened.view({ at, limit: 20 }), c = v.columns || [];
      for (const one of v.branches || []) todo.push(one.at);
      const views = c.length ? [v, opened.view({ at, q: "rclone", limit: 5 }), opened.view({ at, sort: c[c.length - 1].id, desc: false, offset: 3, limit: 5 })] : [v];
      for (const one of views) for (const row of one.rows || [])
        if (row.cells.length !== c.length || row.cells.some((cell, i) => !right(cell, c[i].type)) || row.more.some((m) => typeof m.value !== "string")) { tally.broke.push(`${name}, ${at}: ` + JSON.stringify(row).slice(0, 400)); return; }
    }
    tally.opened++;
  };
  const attempt = (name, b) => {
    const began = Date.now();
    tally.tried++;
    try {
      const got = reader.read(b, where);
      if (got) { tally.read++; JSON.stringify(got); } else tally.notOne++;
      // Every row of every table too, for the long and packed values that SRUM's own tables do not have.
      const db = reader.database(b);
      if (db) for (const t of db.tables.values()) db.rows(t);
    } catch (e) {
      // "Nothing can be read" is a plain sentence from the reader. Anything else is a crash.
      if (e instanceof Error && e.constructor === Error && /^This is an ESE database/.test(e.message)) tally.refused++;
      else tally.broke.push(name + ": " + String(e && e.stack || e).slice(0, 300));
    }
    try { open(name, b); } catch (e) { if (!(e.constructor === Error && /^This is an ESE database/.test(e.message))) tally.broke.push(name + ", opened: " + String(e && e.stack || e).slice(0, 300)); }
    tally.slowest = Math.max(tally.slowest, Date.now() - began);
  };
  for (const cut of [0, 1, 100, 667, 668, 4095, pageSize, pageSize * 2, pageSize * 4 + 7, pageSize * 5, pageSize * 6 - 1, pageSize * 9, bytes.length >> 1, bytes.length - pageSize, bytes.length - 1])
    if (cut <= bytes.length) attempt("cut at " + cut, bytes.subarray(0, cut));
  for (let i = 0; i < 12; i++) attempt("cut at random", bytes.subarray(0, random(bytes.length)));
  const noise = new Uint8Array(pageSize * 40);
  for (let round = 0; round < 6; round++) {
    for (let i = 0; i < noise.length; i++) noise[i] = random(256);
    if (round > 1) noise.set(bytes.subarray(0, pageSize * 2));   // a true header over noise
    attempt("noise " + round, noise);
  }
  // Spoil bytes: scattered, in the catalog, in the page links and tags of whole pages.
  for (let round = 0; round < 60; round++) {
    const b = bytes.slice(), pages = Math.floor(b.length / pageSize), kind = round % 6;
    for (let n = 0; n < 400; n++) {
      const page = kind === 1 ? 5 + random(3) : kind === 2 ? 2 + random(30) : random(pages);
      let at = page * pageSize + random(pageSize);
      if (kind === 3) at = page * pageSize + 16 + random(24);                    // the links and counts at the top of a page
      if (kind === 4) at = (page + 1) * pageSize - 1 - random(64);               // the tags at its end
      if (kind === 5 && n > 40) break;
      if (at < b.length) b[at] = kind === 5 ? 0xff : random(256);
    }
    if (kind === 5) { const page = 2 + random(pages - 2); b.fill(random(2) * 0xff, page * pageSize, (page + 1 + random(4)) * pageSize); }
    attempt("spoilt " + round, b);
  }
  // Every page of the catalog pointing at itself or at its neighbour, and pages swapped about.
  for (let round = 0; round < 12; round++) {
    const b = bytes.slice(), pages = Math.floor(b.length / pageSize);
    for (let n = 0; n < 30; n++) {
      const from = (2 + random(pages - 2)) * pageSize, to = (2 + random(pages - 2)) * pageSize;
      b.copyWithin(to, from, from + pageSize);
    }
    attempt("pages copied over others " + round, b);
  }
  print(tally);
}
