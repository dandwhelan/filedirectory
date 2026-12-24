// Runs docs/unpack.js in Node on one file and prints what came out, as JSON. tests/test_unpack.py reads it.
// Usage: node unpack.js <repo> inflate64 <file> <size it should be>
//        node unpack.js <repo> body <a bodyfile>
//        node unpack.js <repo> untar <file, gzipped or not> <most bytes to keep of one file>
const path = require("path"), fs = require("fs"), crypto = require("crypto");
const [root, what, file, limit] = process.argv.slice(2);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
require(path.join(root, "docs", "unpack.js"));
const U = window.TRAWL_UNPACK(), data = fs.readFileSync(file), sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
// The packed bytes in chunks of ``n``, because where a chunk ends must not matter.
const feed = (b, n) => { let at = 0; return async () => { if (at >= b.length) return null; const c = new Uint8Array(b.subarray(at, at + n)); at += n; return c; }; };
const pull = (stream) => { const r = stream.getReader(); return async () => { const x = await r.read(); return x.done ? null : x.value; }; };
const print = (x) => process.stdout.write(JSON.stringify(x));
(async () => {
  if (what === "inflate64") {
    const out = [];
    for (const n of [data.length || 1, 4096, 1023, 777, ...(data.length < 3000 ? [1] : [])]) {
      try {
        const next = U.inflate64(feed(data, n), Number(limit)), parts = [];
        for (let part; (part = await next());) parts.push(part);
        out.push(sha(Buffer.concat(parts)));
      } catch (e) { out.push(e.message); }
    }
    return print(out);
  }
  if (what === "body") return print(data.toString("utf8").split("\n").filter(Boolean).map((line) => U.bodyRow(line)));
  const zipped = data[0] === 0x1f && data[1] === 0x8b;
  const next = zipped ? pull(new Blob([data]).stream().pipeThrough(new DecompressionStream("gzip"))) : feed(data, 1000);
  const got = await U.untar(next, (name, size) => size <= Number(limit), 1e8), files = [];
  for (const f of got.files) files.push({ name: f.name, size: f.size, when: f.when, sha: f.at < 0 ? null : sha(Buffer.from(await got.blob.slice(f.at, f.at + f.size).arrayBuffer())) });
  print({ files, short: got.short, isTar: U.isTar(zipped ? new Uint8Array(512) : new Uint8Array(data.subarray(0, 512))) });
})().catch((e) => { console.error(e.stack || e); process.exit(1); });
