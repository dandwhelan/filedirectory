// Runs docs/worker.js in Node on a made-up $MFT and prints every progress message the page would be sent, as JSON.
// tests/test_progress.py reads them. Usage: node worker_progress.js <repo> <records>
const path = require("path");
const [root, count] = process.argv.slice(2), N = Number(count);
if (typeof File === "undefined") process.exit(3); // needs Node 20 or later
global.window = {};
global.self = global;
require(path.join(root, "docs/patterns.js"));
require(path.join(root, "docs/worker.js"));
// The worker says how far it is every 150 ms. Here each look at the clock is later than that, so none is left out.
let clock = 0;
Object.defineProperty(global, "performance", { value: { now: () => (clock += 200) }, configurable: true });

// Record 5 is the drive itself. One in twenty of the others is a folder, and the rest are files in it.
const table = Buffer.alloc(N * 1024);
for (let n = 0; n < N; n++) {
  const o = n * 1024, dir = n < 6 || n % 20 === 6, parent = n < 6 || dir ? 5 : 6 + 20 * Math.floor((n - 6) / 20);
  const name = Buffer.from(n === 5 ? "." : dir ? "Folder " + n : "file " + n + ".txt", "utf16le"), time = 133500000000000000n + BigInt(n);
  table.write("FILE", o, "latin1");
  table.writeUInt16LE(48, o + 4); table.writeUInt16LE(3, o + 6);
  table.writeUInt16LE(1, o + 16); table.writeUInt16LE(56, o + 20); table.writeUInt16LE(dir ? 3 : 1, o + 22); table.writeUInt32LE(1024, o + 28);
  let a = o + 56;
  table.writeUInt32LE(0x10, a); table.writeUInt32LE(72, a + 4); table.writeUInt32LE(48, a + 16); table.writeUInt16LE(24, a + 20);
  for (let i = 0; i < 4; i++) table.writeBigUInt64LE(time, a + 24 + i * 8);
  a += 72;
  const length = 66 + name.length, whole = (24 + length + 7) & ~7;
  table.writeUInt32LE(0x30, a); table.writeUInt32LE(whole, a + 4); table.writeUInt32LE(length, a + 16); table.writeUInt16LE(24, a + 20);
  table.writeUInt32LE(parent, a + 24); table.writeUInt16LE(1, a + 30);
  for (let i = 0; i < 4; i++) table.writeBigUInt64LE(time, a + 32 + i * 8);
  table[a + 88] = name.length / 2; table[a + 89] = 1;
  name.copy(table, a + 90);
  a += whole;
  table.writeUInt32LE(0xffffffff, a); table.writeUInt32LE(a + 8 - o, o + 24);
}

const said = [];
global.postMessage = (data) => {
  if (data.type === "error") { console.error(data.message); process.exit(1); }
  if (data.type === "progress") said.push(data);
  if (data.type === "done") { process.stdout.write(JSON.stringify({ said, files: data.summary.files })); process.stdout.write("", () => process.exit(0)); }
};
window.JEB_WORKER();
const R = window.JEB_RULES;
global.onmessage({ data: { type: "load", file: new File([table], "$MFT"), rules: R, includeDeleted: false } });
