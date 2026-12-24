// Runs docs/evidence/browser.js in Node and prints what it read, as JSON. tests/test_evidence_browser.py reads it.
// Every name, address and account here is made up.
// Usage: node evidence_browser.js <repo> make <folder>                   write made-up databases with the maker
//        node evidence_browser.js <repo> read <where path>=<file> ...    what the reader returns, and every row of every table
//        node evidence_browser.js <repo> look <where path>=<file> <json>  what the viewer answers to each question in the JSON, a list; null when it opens nothing
//        node evidence_browser.js <repo> names <json>                    the browser and profile read from each path in the JSON, a list
//        node evidence_browser.js <repo> damaged <file> ...              cut short, scrambled and looping copies: nothing may hang
//        node evidence_browser.js <repo> many                            more visits than are kept
const path = require("path"), fs = require("fs");
const [root, what, ...rest] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.join(root, "docs", "evidence", "browser.js"));
require(path.join(root, "docs", "evidence", "browser.make.js"));
// As the worker gets them: from their text alone.
const R = new Function("return (" + window.TRAWL_READERS.browser.toString() + ")()")();
const M = new Function("return (" + window.TRAWL_MAKERS.browser.toString() + ")()")();
const load = (file) => new Uint8Array(fs.readFileSync(file));
const T = Date.parse("2026-03-12T23:40:00Z") / 1000;

function where(full) {
  const parts = full.split("/"), at = parts.indexOf("Users");
  return { path: full, folder: parts.slice(1, -1).join("\\"), name: parts[parts.length - 1], user: at >= 0 ? parts[at + 1] : "", size: 0, created: 0, modified: 0 };
}

function make(folder) {
  const out = {}, put = (name, bytes) => { fs.writeFileSync(path.join(folder, name), bytes); out[name] = bytes.length; };
  const few = {
    visits: [{ t: T, url: "https://files.example.com/", title: "Shared files", typed: true }, { t: T + 60.999999, url: "https://files.example.com/a?b=c", title: "A \u00e9 \u{1f600}" },
      { t: T + 90, url: "https://mail.example.org/inbox", title: "Inbox", device: "phone" }],
    searches: [{ t: T - 60, term: "how to copy a whole drive" }, { t: T + 30, term: "Send large files" }],
    downloads: [{ t: T + 100, path: "C:\\Users\\j.example\\Downloads\\tool #1.zip", urls: ["https://files.example.com/get?id=7", "https://cdn.example.net/tool.zip"], size: 4404019, page: "https://files.example.com/", mime: "application/zip" },
      { t: T + 200, path: "\\\\fs01\\share\\part.iso", url: "https://cdn.example.net/part.iso", size: 4096, received: 1024, state: 4, danger: 2 }],
  };
  const lots = { visits: [], downloads: [], searches: [] };
  for (let i = 0; i < 6000; i++) lots.visits.push({ t: T + i * 7, url: `https://h${i % 40}.example.com/p/${i % 2500}` + (i % 50 ? "" : "?" + "q".repeat(300 + i * 2)), title: "Page " + (i % 2500), typed: i % 9 === 0 });
  for (let i = 0; i < 300; i++) { lots.downloads.push({ t: T + i * 11, path: `C:\\Users\\s.sample\\Downloads\\f${i}.bin`, url: `https://cdn.example.net/f${i}.bin`, size: i * 1000 }); lots.searches.push({ t: T + i * 13, term: "term " + i }); }
  put("few-History", M.chrome(few));
  put("few-places.sqlite", M.firefox(few));
  put("none-History", M.chrome({}));
  put("none-places.sqlite", M.firefox({}));
  for (const pageSize of [512, 1024, 4096, 65536]) { put(`lots-${pageSize}-History`, M.chrome(lots, { pageSize })); put(`lots-${pageSize}-places.sqlite`, M.firefox(lots, { pageSize })); }
  put("wal-History", M.chrome(few, { wal: true }));
  // A download for each of Chrome's danger types, and one that a virus scanner stopped.
  put("danger-History", M.chrome({ downloads: [...Array(26).keys()].map((danger) => ({ t: T + danger, path: `C:\\Users\\j.example\\Downloads\\d${danger}.exe`, url: "https://cdn.example.net/d.exe", size: 2500000, danger })) }));
  // Searches: by the browser's own table, and by the address of a page of results. The second is loaded again, the
  // third asked again two minutes and then two hours later, and one is only gone back to a day later.
  const found = (t, url, transition) => ({ t: T + t, url, title: "Results", ...(transition === undefined ? {} : { transition }) });
  const asked = [found(10, "https://www.google.co.uk/search?q=rclone+config%20file&oq=rclone"), found(20, "https://www.bing.com/search?q=7zip&form=QBLH"), found(5000, "https://www.bing.com/search?q=7zip&form=QBLH", 0x30000008), found(30, "https://duckduckgo.com/?t=h_&q=a%26b"),
    found(150, "https://duckduckgo.com/?q=A%26b&ia=web"), found(7350, "https://duckduckgo.com/?q=a%26b&ia=web"), found(86400, "https://www.google.co.uk/search?q=rclone+config%20file&oq=rclone", 0x31000000), found(40, "https://www.google.com/url?q=https://files.example.com/"), found(50, "https://google.example.com/search?q=not+a+search")];
  put("asked-History", M.chrome({ visits: asked, searches: [{ t: T + 60, term: "send large files", url: "https://intranet.example.org/find?words=send+large+files" }] }));
  put("asked-places.sqlite", M.firefox({ visits: asked.map((v) => ({ ...v, type: v.transition === 0x30000008 ? 9 : 1 })) }));
  // Addresses that would let someone in. HUSH stands for the secret in each: it must never come out.
  const secret = ["https://j.example:HUSH01@files.example.com/a", "https://id.example.com/cb?code=HUSH02&state=ok", "https://id.example.com/cb#access_token=HUSH03&id_token=HUSH04&expires_in=60", "https://id.example.com/go?next=https%3A%2F%2Ffiles.example.com%2F%3Ftoken%3DHUSH05%26page%3D2&lang=en",
    "https://store.example.net/a.zip?X-Amz-Date=20260312&X-Amz-Credential=HUSH06&X-Amz-Signature=HUSH07", "https://app.example.com/list;jsessionid=HUSH08?sort=name", "https://app.example.com/?user%5Bpassword%5D=HUSH09&apiKey=HUSH10&sessionId=HUSH11&sig=HUSH12&auth=HUSH13",
    "https://app.example.com/reset-password/HUSH14a9f8e7d6c5b4", "https://app.example.com/v/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJIVVNIMTUifQ.SHUSH15flKxwRJSMeKKF", "https://app.example.com/search?q=monkey&keyword=plain&page=3"];
  const hush = { visits: secret.map((url, i) => ({ t: T + i, url, title: i === 1 ? "Signed in: " + url : "Page " + i })), downloads: [{ t: T + 50, path: "C:\\Users\\j.example\\Downloads\\a.zip", urls: [secret[1], secret[4]], page: secret[2], referrer: secret[3], size: 10 }] };
  put("secret-History", M.chrome(hush));
  put("secret-places.sqlite", M.firefox(hush));
  put("sizes.sqlite", M.sqlite([{ sql: "CREATE TABLE v(id INTEGER PRIMARY KEY, a, b)", rows: [0, 1, -1, 127, 128, -129, 32768, 8388608, -8388609, 2147483648, 140737488355328, 9007199254740991n, 13417767600000001n, -9223372036854775808n, 1.5, "", null].map((a, i) => [i * 100 + 1, a, "x".repeat(i * 300)]) }], { pageSize: 1024 }));
  return out;
}

function readAll(file, full) {
  const bytes = load(file), t = R.tables(bytes), out = { result: R.read(bytes, where(full)), tables: {} };
  for (const name of t.names) { const columns = t.columns(name); out.tables[name] = { columns, rows: t.rows(name, columns) }; }
  return out;
}

function damaged(files) {
  const tally = { tries: 0, read: 0, opened: 0, none: 0, threw: 0, slowest: 0, bad: [] };
  let seed = 12345;
  const random = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return Math.floor((seed / 4294967296) * n); };
  // Every way into the file, a few questions each: a view must come back whole, or a plain sentence.
  const right = (v, type) => (type === "time" || type === "size" || type === "number" ? Number.isFinite(v) : typeof v === "string" && !/undefined|NaN|\[object/.test(v));
  function open(name, bytes, w) {
    const opened = R.look(bytes, w);
    if (!opened) return;
    const todo = [""], met = new Set();
    while (todo.length) {
      const at = todo.pop();
      if (met.has(at)) continue;
      met.add(at);
      const v = opened.view({ at, limit: 50 }), c = v.columns || [];
      for (const b of v.branches || []) todo.push(b.at);
      const views = c.length ? [v, opened.view({ at, q: "example", limit: 5 }), opened.view({ at, sort: c[c.length - 1].id, desc: false, offset: 3, limit: 5 })] : [v];
      for (const one of views) for (const row of one.rows || []) if (row.cells.length !== c.length || row.cells.some((cell, i) => !right(cell, c[i].type)) || row.more.some((m) => typeof m.value !== "string")) { tally.bad.push(`${name}, ${at}: ` + JSON.stringify(row).slice(0, 500)); return; }
    }
    tally.opened++;
  }
  function attempt(name, bytes, w) {
    const start = performance.now();
    tally.tries++;
    try {
      const r = R.read(bytes, w);
      if (r) { tally.read++; JSON.stringify(r); for (const e of r.events) if (!Number.isInteger(e.t) || e.t <= 0 || typeof e.detail !== "string" || e.detail.includes("undefined") || e.detail.includes("NaN")) { tally.bad.push(name + ": " + JSON.stringify(e)); break; } } else tally.none++;
    } catch (e) { tally.threw++; if (e.constructor !== Error) tally.bad.push(name + ": " + e.stack); }
    try { open(name, bytes, w); } catch (e) { if (e.constructor !== Error) tally.bad.push(name + ", opened: " + e.stack); }
    tally.slowest = Math.max(tally.slowest, performance.now() - start);
  }
  for (const file of files) {
    const good = load(file), w = where("C/Users/j.example/x/" + (/places/.test(file) ? "places.sqlite" : "History")), size = (good[16] << 8 | good[17]) === 1 ? 65536 : good[16] << 8 | good[17];
    for (const n of [0, 1, 15, 16, 99, 100, 511, 512, size - 1, size, size + 1, size * 2]) attempt(`${file} cut to ${n}`, good.slice(0, n), w);
    for (let i = 0; i < 40; i++) { const n = random(good.length); attempt(`${file} cut to ${n}`, good.slice(0, n), w); }
    // Bytes anywhere, bytes at the start of pages (their headers and pointers), and whole pages of noise or nothing.
    for (let i = 0; i < 150; i++) {
      const b = good.slice(), changes = 1 + random(200);
      for (let k = 0; k < changes; k++) {
        const page = random(b.length / size) * size;
        if (i % 3 === 0) b[100 + random(b.length - 100)] = random(256);
        else if (i % 3 === 1) b[page + random(40) + (page ? 0 : 100)] = random(256);
        else if (k < 6 && page) for (let o = page; o < page + size; o++) b[o] = i % 2 ? random(256) : 0;
      }
      attempt(`${file} scrambled ${i}`, b, w);
    }
    // Every page pointing at one page, or itself; and every row claiming to be as long as the file.
    for (const to of [0, 1, 2, 3, 0x7fffffff]) {
      const b = good.slice(), dv = new DataView(b.buffer);
      for (let p = size; p + size <= b.length; p += size) {
        const link = to || p / size + 1;
        if (b[p] === 5) { dv.setUint32(p + 8, link); for (let i = 0, n = dv.getUint16(p + 3); i < n; i++) dv.setUint32(p + dv.getUint16(p + 12 + i * 2), link); }
        else if (b[p] !== 13) dv.setUint32(p, link);
      }
      attempt(`${file} pointing at ${to || "itself"}`, b, w);
    }
    const huge = good.slice(), n = huge.length - 1;
    for (let p = size; p + size <= huge.length; p += size) if (huge[p] === 13) for (let i = 0, c = huge[p + 3] << 8 | huge[p + 4]; i < c; i++) { const o = p + (huge[p + 8 + i * 2] << 8 | huge[p + 9 + i * 2]); huge.set([128 | n >> 21, 128 | n >> 14 & 127, 128 | n >> 7 & 127, n & 127], o); }
    attempt(`${file} with rows as long as the file`, huge, w);
    // Every cell of every leaf being the same cell.
    const same = good.slice();
    for (let p = size; p + size <= same.length; p += size) if (same[p] === 13) { same[p + 3] = (size / 4) >> 8; same[p + 4] = 0; for (let o = p + 10; o < p + size / 2; o += 2) { same[o] = same[p + 8]; same[o + 1] = same[p + 9]; } }
    attempt(`${file} with one cell many times`, same, w);
  }
  tally.slowest = Math.round(tally.slowest);
  return tally;
}

function many() {
  const visits = [];
  for (let i = 0; i < 100250; i++) visits.push({ t: T + i, url: "https://h.example.com/" + i, title: "Page " + i });
  const bytes = M.chrome({ visits }), start = performance.now(), r = R.read(bytes, where("C/Users/j.example/History"));
  return { ms: Math.round(performance.now() - start), size: bytes.length, records: r.records, events: r.events.length, first: r.events[0], from: r.from, to: r.to, notes: r.notes, what: r.what };
}

function look(pair, asks) {
  const cut = pair.indexOf("="), opened = R.look(load(pair.slice(cut + 1)), where(pair.slice(0, cut)));
  return opened && JSON.parse(fs.readFileSync(asks, "utf8")).map((ask) => opened.view(ask));
}

function names(paths) {
  const bytes = { chromium: M.chrome({ visits: [{ t: T, url: "https://files.example.com/" }], downloads: [{ t: T, path: "a", url: "https://files.example.com/a", size: 1 }], searches: [{ t: T, term: "a" }] }), firefox: M.firefox({ visits: [{ t: T, url: "https://files.example.com/" }] }) };
  return JSON.parse(fs.readFileSync(paths, "utf8")).map((full) => {
    const got = R.read(bytes[/places\.sqlite$/.test(full) ? "firefox" : "chromium"], where(full));
    return { what: got.what, browser: [...new Set(got.events.map((e) => e.browser))], profile: [...new Set(got.events.map((e) => e.profile))], says: got.events.filter((e) => e.kind !== "visit").map((e) => e.detail) };
  });
}

let out;
if (what === "make") out = make(rest[0]);
else if (what === "read") { out = {}; for (const pair of rest) { const cut = pair.indexOf("="); out[pair.slice(cut + 1)] = readAll(pair.slice(cut + 1), pair.slice(0, cut)); } }
else if (what === "look") out = look(...rest);
else if (what === "names") out = names(rest[0]);
else if (what === "damaged") out = damaged(rest);
else if (what === "many") out = many();
else { console.error("Say make, read, look, names, damaged or many."); process.exit(1); }
process.stdout.write(JSON.stringify(out, (k, v) => (typeof v === "bigint" ? { big: String(v) } : v)));
