// Reads Windows registry hives: SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat and Amcache.hve.
//
// A hive is a 4,096-byte header ("regf"), then bins ("hbin") of cells. A cell starts with its size, which is
// negative while the cell is in use. A key is an "nk" cell: its name, when it was last written, a list of its
// subkeys ("lf", "lh" or "li", or "ri" for a list of those) and a list of its values ("vk"). A value's data is
// in the "vk" itself when it is four bytes or fewer, in a cell of its own, or in pieces of 16,344 bytes
// ("db") when it is larger than one piece.
//
// Only the keys named below are opened, so a large hive reads quickly. What is taken from each hive is in the
// tables and the short functions after `parse`: to read more, add a row to a table or a function to a hive's
// list in HIVES. Password hashes are never read: of an account, only the F value (times and counts) is opened.
//
// Besides the usual parts, a result can have `accounts` (account numbers and names), `zone` ({ bias, name }: UTC is
// local time plus `bias` minutes) and `counts` (pairs of words and a number). A "browsed" event has `visit`: true
// when its time is when the folder was opened, false when it is only the folder's own time.
//
// A hive copied from a running machine is behind the times: its newest changes are in the .LOG1 and .LOG2 files beside
// it. Given their bytes as `where.logs`, `replay` puts them back first, on a copy, the way Windows does.
//
// `look` opens one hive to walk through and search. Its rules on what is never shown are in `secret` and `scrub`.
(function (root) {
  "use strict";
  function reader() {
    const BASE = 4096, NONE = 0xffffffff, PIECE = 16344;
    const SZ = 1, EXPAND_SZ = 2, BINARY = 3, DWORD = 4, DWORD_BE = 5, LINK = 6, MULTI_SZ = 7, QWORD = 11;
    // Nothing is followed further than this, however long a damaged hive says it is.
    const MOST = { cells: 1e7, subkeys: 200000, values: 20000, data: 16 * 1024 ** 2, copied: 256 * 1024 ** 2,
      services: 5000, devices: 2000, folders: 20000, deep: 64, item: 4096, keys: 5000, programs: 50000, entries: 5000, rows: 200, events: 200000,
      branches: 2000, hits: 5000, page: 1000, cell: 300, whole: 4096, seconds: 3 };
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const u16 = (b, o) => b[o] | (b[o + 1] << 8);
    const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const sane = (s) => s > 315532800 && s < 4102444800; // 1980 to 2100
    // A FILETIME as Unix seconds, or 0 when it is not a believable time.
    const fileTime = (b, o) => { const s = Math.floor((u32(b, o + 4) * 4294967296 + u32(b, o)) / 1e7) - 11644473600; return sane(s) ? s : 0; };
    const stamp = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
    const wide = (b, from, to) => utf16.decode(b.subarray(from, from + ((to - from) & ~1)));
    const upTo = (s) => { const end = s.indexOf("\0"); return end < 0 ? s : s.slice(0, end); };
    const thousands = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");

    // ---- changes waiting in the .LOG files
    // Windows writes a change to a log first and to the hive some time later. The hive's header has two numbers, which
    // differ until everything is in the hive. There are two kinds of log, and both start with a copy of that header:
    //   from Windows 8.1, sets of changes ("HvLE") numbered in a row, each with two hashes and the pages it changed;
    //   before that, one set: "DIRT", a bit for each 512 bytes of the hive that changed, and then those bytes.
    // What is accepted here is what Windows was seen to accept: a log with the same time in its header as the hive, whose
    // first number is not below the hive's second one. Where one log does not follow on from the other, only the newer is used.
    const REGF = 0x66676572, HVLE = 0x454c7648, DIRT = 0x54524944, HBIN = 0x6e696268;
    // The header ends with a sum of the 508 bytes before it.
    function sound(b) {
      if (b.length < 512 || u32(b, 0) !== REGF) return false;
      let sum = 0;
      for (let o = 0; o < 508; o += 4) sum ^= u32(b, o);
      return (sum === -1 ? 0xfffffffe : sum === 0 ? 1 : sum >>> 0) === u32(b, 508);
    }
    // The hash on a set of changes: Marvin32, which Windows always starts from the same number here.
    function hashed(b, from, to, at) {
      let lo = 0x7a4e55c5, hi = 0x82ef4d88 | 0, rest = 0x80, o = from;
      const mix = (v) => {
        lo = (lo + v) | 0; hi ^= lo;
        lo = (((lo << 20) | (lo >>> 12)) + hi) | 0; hi = ((hi << 9) | (hi >>> 23)) ^ lo;
        lo = (((lo << 27) | (lo >>> 5)) + hi) | 0; hi = (hi << 19) | (hi >>> 13);
      };
      for (; o + 4 <= to; o += 4) mix(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24));
      for (let i = to - 1; i >= o; i--) rest = (rest << 8) | b[i];
      mix(rest); mix(0);
      return lo >>> 0 === u32(b, at) && hi >>> 0 === u32(b, at + 4);
    }
    // The sets in a newer log, up to the first that is damaged or out of turn. What follows the last good one is usually
    // left over from before Windows started the log again, and has a lower number. A higher one means some are missing.
    function setsIn(log, most) {
      const sets = [], first = u32(log, 4);
      let o = 512, damaged = false;
      while (o + 40 <= log.length && u32(log, o) === HVLE) {
        const number = u32(log, o + 12);
        if (number !== first + sets.length) { damaged = number > first + sets.length; break; }
        const size = u32(log, o + 4), bins = u32(log, o + 16), count = u32(log, o + 20), pages = [];
        damaged = !hashed(log, o, o + 32, o + 32) || size < 40 || o + size > log.length || (size & 511) !== 0 || count > (size - 40) / 8 || (bins & 4095) !== 0 || bins > most || !hashed(log, o + 40, o + size, o + 24);
        for (let i = 0, from = o + 40 + count * 8; !damaged && i < count; i++) {
          const to = u32(log, o + 40 + i * 8), length = u32(log, o + 44 + i * 8);
          if (to + length > bins || from + length > o + size) damaged = true;
          pages.push([to, log.subarray(from, from + length)]);
          from += length;
        }
        if (damaged) break;
        sets.push({ bins, pages });
        o += size;
      }
      return { log, first, sets, damaged, end: first + sets.length };
    }
    // The one set in an older log. Bits that follow each other are one stretch of bytes.
    function setIn(log, most) {
      const bins = u32(log, 0x28), sectors = bins / 512, pages = [];
      let from = Math.ceil((516 + sectors / 8) / 512) * 512, damaged = (bins & 4095) !== 0 || bins > most || u32(log, 4) !== u32(log, 8) || from > log.length;
      for (let i = 0; !damaged && i < sectors; i++) {
        if (!((log[516 + (i >> 3)] >> (i & 7)) & 1)) continue;
        if (from + 512 > log.length) { damaged = true; break; }
        const last = pages[pages.length - 1];
        if (last && last[0] + last[2] === i * 512) last[2] += 512; else pages.push([i * 512, from, 512]);
        from += 512;
      }
      const first = u32(log, 4);
      return { log, first, sets: damaged ? [] : [{ bins, pages: pages.map(([to, at, length]) => [to, log.subarray(at, at + length)]) }], damaged, end: first + 1 };
    }
    // How many places a bin should start and does not.
    function broken(b) {
      const end = Math.min(b.length, BASE + u32(b, 0x28));
      let bad = 0;
      for (let p = BASE; p + 32 <= end;) {
        const size = u32(b, p + 8), good = u32(b, p) === HBIN && u32(b, p + 4) === p - BASE && size >= BASE && !(size & 4095);
        if (!good) bad++;
        p += good ? size : BASE;
      }
      return bad;
    }
    // The hive with the changes in its logs put back, and a sentence on what was done: { bytes, said }. The bytes given are
    // never changed. A log that is missing, damaged or another hive's leaves the hive as it was.
    function replay(b, logs) {
      const as = { bytes: b, said: "" };
      if (b.length < BASE + 40 || u32(b, 0) !== REGF || u32(b, 0x1c) !== 0) return as;
      const good = sound(b), behind = u32(b, 4) !== u32(b, 8), given = (Array.isArray(logs) ? logs : []).filter((log) => ArrayBuffer.isView(log) && log.length > 516);
      if (good && !behind) return as;
      const START = "This hive was not closed cleanly, ", LOST = ", so its newest changes may be missing.";
      if (!given.length) return behind ? { bytes: b, said: START + "so its newest changes may be in the .LOG files beside it, which are missing or empty." } : as;
      const most = b.length + 64 * 1024 ** 2; // no hive grows further than this between two writes
      const mine = given.filter((log) => sound(log) && (!good || (u32(log, 12) === u32(b, 12) && u32(log, 16) === u32(b, 16))));
      const newer = mine.filter((log) => u32(log, 0x1c) === 6 && u32(log, 512) === HVLE), older = mine.filter((log) => u32(log, 0x1c) === 1 && u32(log, 512) === DIRT);
      // A log from before the hive was last closed has nothing the hive has not.
      const old = (log) => good && sound(log) && u32(log, 4) < u32(b, 8), logged = given.filter((log) => u32(log, 0) === REGF);
      const kind = newer.length ? newer : older, fresh = kind.filter((log) => !good || u32(log, 4) >= u32(b, 8));
      const all = fresh.map((log) => (newer.length ? setsIn : setIn)(log, most)).sort((x, y) => x.first - y.first);
      let use = all.filter((one) => one.sets.length);
      if (use.length > 1 && (kind === older || use[use.length - 2].end !== use[use.length - 1].first)) use = use.slice(-1);
      const last = use[use.length - 1], no = { bytes: b, said: behind ? START + (logged.length && logged.every(old) ? "and the .LOG files beside it are older than it is" : "and the .LOG files beside it are damaged or do not match it") + LOST : "" };
      if (!last) return no;
      const after = last.damaged || all.some((one) => one.first > last.first), before = (kind === newer && all.some((one) => one.first < use[0].first)) || logged.some((log) => !mine.includes(log) && !old(log));
      const lost = after ? " What came after that was damaged, so anything newer is missing." : before ? " Others could not be used, so a few changes may be missing." : "";
      const sets = use.flatMap((one) => one.sets), bins = sets[sets.length - 1].bins, out = new Uint8Array(sets.reduce((n, set) => Math.max(n, BASE + set.bins), b.length)), dv = new DataView(out.buffer);
      out.set(b);
      if (!good) out.set(last.log.subarray(0, 512)); // the header itself is damaged, and the log has a copy
      for (const set of sets) for (const [to, bytes] of set.pages) out.set(bytes, BASE + to);
      dv.setUint32(4, last.end - 1, true);
      dv.setUint32(8, last.end - 1, true);
      dv.setUint32(0x1c, 0, true);
      dv.setUint32(0x28, bins, true);
      if (broken(out) > broken(b)) return no;
      return { bytes: out, said: (newer.length ? `Its newest changes were in the .LOG files beside it: ${thousands(sets.length)} ${sets.length === 1 ? "set of them was" : "sets of them were"} put back.` : "Its newest changes were in the .LOG file beside it, and were put back.") + lost };
    }

    // ---- the format
    // Opens a hive: null when the bytes are not one. Nothing is read until a key is asked for.
    function parse(b) {
      const n = b.length;
      if (n < 4 || u32(b, 0) !== REGF) return null;
      if (n < BASE + 40) throw new Error("This registry hive is cut short: nothing after its first block is there.");
      const dv = new DataView(b.buffer, b.byteOffset, n);
      const minor = u32(b, 0x18), size = u32(b, 0x28);
      let cells = 0, copied = 0, at = 0, len = 0;

      // Opens the cell at an offset: `at` is where its contents start and `len` how long they are.
      function cell(off) {
        if (off === NONE || off < 32 || (off & 7)) return false;
        const p = BASE + off;
        if (p + 8 > n || ++cells > MOST.cells) return false;
        const sized = dv.getInt32(p, true);
        if (sized > -8) return false; // free, or too small to be a cell
        at = p + 4; len = -sized - 4;
        return at + len <= n;
      }
      const latin = (from, count) => String.fromCharCode.apply(null, b.subarray(from, from + count));

      function key(off, parent) {
        if (!cell(off) || len < 0x4c || u16(b, at) !== 0x6b6e) return null; // "nk"
        const count = u16(b, at + 0x48), from = at + 0x4c;
        if (count > len - 0x4c) return null;
        // A name with only Latin-1 letters is kept one byte a letter, and flagged.
        const name = u16(b, at + 2) & 0x20 ? latin(from, count) : wide(b, from, from + count);
        return { name, off, path: parent ? parent + "\\" + name : parent === null ? "" : name, t: fileTime(b, at + 4),
          subkeys: u32(b, at + 0x14), list: u32(b, at + 0x1c), count: u32(b, at + 0x24), values: u32(b, at + 0x28) };
      }

      // Calls fn with the offset of each subkey, and the hash of its name where the list keeps one (else -1),
      // until fn returns true.
      const LF = 0x666c, LH = 0x686c, LI = 0x696c, RI = 0x6972;
      function each(k, fn, most) {
        if (!k || !k.subkeys || !cell(k.list)) return;
        let seen = 0;
        const leaf = (from, sig, count) => {
          const step = sig === LI ? 4 : 8;
          for (let i = 0; i < count && seen < most; i++, seen++) if (fn(u32(b, from + i * step), sig === LH ? u32(b, from + i * step + 4) : -1)) return true;
          return false;
        };
        const fits = (sig) => Math.min(u16(b, at + 2), Math.floor((len - 4) / (sig === LI ? 4 : 8)));
        const sig = u16(b, at);
        if (sig === LF || sig === LH || sig === LI) leaf(at + 4, sig, fits(sig));
        if (sig !== RI) return;
        const from = at + 4, lists = Math.min(u16(b, at + 2), (len - 4) >> 2);
        for (let i = 0; i < lists && seen < most; i++) {
          if (!cell(u32(b, from + i * 4))) continue;
          const inner = u16(b, at);
          if ((inner === LF || inner === LH || inner === LI) && leaf(at + 4, inner, fits(inner))) return;
        }
      }
      function subkeys(k, most) {
        const out = [];
        each(k, (off) => { const kid = key(off, k.path); if (kid) out.push(kid); }, most || MOST.subkeys);
        return out;
      }
      function child(k, name) {
        const want = name.toLowerCase(), plain = /^[\x20-\x7e]*$/.test(name);
        let hash = 0, found = null;
        // The hash Windows keeps beside each name: 37 times the hash so far, plus the letter in capitals.
        for (let i = 0; plain && i < name.length; i++) { const c = name.charCodeAt(i); hash = (Math.imul(hash, 37) + (c > 96 && c < 123 ? c - 32 : c)) >>> 0; }
        each(k, (off, hashed) => {
          if (plain && hashed >= 0 && hashed !== hash) return false;
          const kid = key(off, k.path);
          if (!kid || kid.name.toLowerCase() !== want) return false;
          found = kid;
          return true;
        }, MOST.subkeys);
        return found;
      }

      const NOTHING = new Map();
      // A key's values by name in small letters, in the order the key lists them. The data is read when asked for.
      function values(k) {
        if (!k || !k.count || !cell(k.values)) return NOTHING;
        const out = new Map(), from = at, count = Math.min(k.count, len >> 2, MOST.values);
        for (let i = 0; i < count; i++) { const v = value(u32(b, from + i * 4)); if (v) out.set(v.name.toLowerCase(), v); }
        return out;
      }
      function value(off) {
        if (!cell(off) || len < 0x14 || u16(b, at) !== 0x6b76) return null; // "vk"
        const named = u16(b, at + 2), sized = u32(b, at + 4);
        if (named > len - 0x14) return null;
        const name = u16(b, at + 0x10) & 1 ? latin(at + 0x14, named) : wide(b, at + 0x14, at + 0x14 + named);
        return { name, type: u32(b, at + 12), size: sized & 0x7fffffff, held: sized >= 0x80000000, data: u32(b, at + 8), at: at + 8 };
      }
      function data(v) {
        if (!v) return null;
        if (v.held) return b.subarray(v.at, v.at + Math.min(v.size, 4));
        if (!v.size) return b.subarray(0, 0);
        if (!cell(v.data)) return null;
        if (v.size > PIECE && minor > 3 && len >= 8 && u16(b, at) === 0x6264) { // "db": in pieces
          const pieces = u16(b, at + 2);
          if (!cell(u32(b, at + 4))) return null;
          const from = at, count = Math.min(pieces, len >> 2), whole = Math.min(v.size, MOST.data, count * PIECE);
          if ((copied += whole) > MOST.copied) return null;
          const out = new Uint8Array(whole);
          let o = 0;
          for (let i = 0; i < count && o < whole; i++) {
            if (!cell(u32(b, from + i * 4))) break;
            const take = Math.min(PIECE, len, whole - o);
            out.set(b.subarray(at, at + take), o);
            o += take;
          }
          return o < whole ? out.subarray(0, o) : out;
        }
        return b.subarray(at, at + Math.min(v.size, len, MOST.data));
      }
      const str = (v) => { const d = v && (v.type === SZ || v.type === EXPAND_SZ || v.type === MULTI_SZ) ? data(v) : null; return d ? upTo(wide(d, 0, d.length)) : ""; };
      const strings = (v) => { const d = v && (v.type === MULTI_SZ || v.type === BINARY || v.type === SZ) ? data(v) : null; return d ? wide(d, 0, d.length).split("\0").filter(Boolean) : []; };
      function num(v) {
        const d = v && (v.type === DWORD || v.type === DWORD_BE || v.type === QWORD) ? data(v) : null;
        if (!d || d.length < 4) return null;
        if (v.type === DWORD_BE) return ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
        return v.type === QWORD && d.length >= 8 ? u32(d, 4) * 4294967296 + u32(d, 0) : u32(d, 0);
      }

      // How many keys the hive holds, counted bin by bin without following anything.
      function count() {
        const end = Math.min(n, BASE + size);
        let keys = 0, p = BASE;
        while (p + 40 <= end) {
          const sized = u32(b, p + 8), whole = u32(b, p) === HBIN && sized >= BASE && !(sized & 4095);
          const stop = Math.min(end, p + (whole ? sized : BASE));
          for (let c = p + 32; whole && c + 8 <= stop;) {
            const s = dv.getInt32(c, true), l = s < 0 ? -s : s;
            if (l < 8 || (l & 7)) break;
            if (s < 0 && b[c + 4] === 0x6e && b[c + 5] === 0x6b) keys++;
            c += l;
          }
          p = stop;
        }
        return keys;
      }

      // Looks for text from a key down: in the names of keys, and in the names and the text of their values. Letters are
      // compared where they lie, in small or capital, so nothing is made into a string until it matches. `keep(hit)` says
      // whether a match may be told, and `until` is when to stop, in milliseconds. A key is looked at once, however often a
      // damaged hive lists it, so a hive that goes round in a circle comes to an end. A step on the way is
      // { off, up, name }: a key, and the one it is in.
      function hunt(from, q, until, keep) {
        const letters = (text, fn) => Array.from({ length: text.length }, (unused, i) => { const c = fn(text[i]); return (c.length === 1 ? c : text[i]).charCodeAt(0); });
        const pairs = (text) => ({ low: letters(text, (c) => c.toLowerCase()), high: letters(text, (c) => c.toUpperCase()) });
        const has = ({ low, high }, d, start, to, step) => {
          const size = low.length, last = to - size * step, l = low[0], u = high[0];
          for (let o = start; o <= last; o += step) {
            const c = step === 1 ? d[o] : d[o] | (d[o + 1] << 8);
            if (c !== l && c !== u) continue;
            let i = 1;
            for (; i < size; i++) { const c2 = step === 1 ? d[o + i] : u16(d, o + i * 2); if (c2 !== low[i] && c2 !== high[i]) break; }
            if (i === size) return true;
          }
          return false;
        };
        const want = pairs(q), small = q.toLowerCase(), seen = new Uint8Array((n >> 6) + 1), out = { hits: [], keys: 0, stopped: "" };
        // "CurrentVersion\Run" is the end of one key's name, a key in it, and so on: the last part is how a name starts.
        const parts = q.toLowerCase().split("\\").filter(Boolean), part = parts.length > 1 ? pairs(parts[parts.length - 1]) : null;
        const chain = (step) => {
          for (let i = parts.length - 2, up = step.up; i >= 0; i--, up = up.up) {
            const name = up && up.up ? nameOf(up).toLowerCase() : "";
            if (!name || (i ? name !== parts[i] : !name.endsWith(parts[i]))) return false;
          }
          return true;
        };
        const nameOf = (step) => { if (step.name === undefined) { const k = key(step.off, ""); step.name = k ? k.name : ""; } return step.name; };
        const tell = (hit) => { if (!keep || keep(hit)) out.hits.push(hit); return out.hits.length >= MOST.hits; };
        // One value: true when it was one match too many.
        const matches = (off, step) => {
          if (!cell(off) || len < 0x14 || u16(b, at) !== 0x6b76) return false;
          const vk = at, size = Math.min(u16(b, vk + 2), len - 0x14), sized = u32(b, vk + 4), type = u32(b, vk + 12), text = type === SZ || type === EXPAND_SZ || type === MULTI_SZ || type === LINK;
          if (step.assist === 3 && type === BINARY ? readable((value(off) || { name: "" }).name).toLowerCase().includes(small) : has(want, b, vk + 0x14, vk + 0x14 + size, u16(b, vk + 0x10) & 1 ? 1 : 2)) return tell({ step, off, name: true });
          if (sized >= 0x80000000 || sized < want.low.length * 2) return false;
          if (sized > PIECE) { const whole = text ? data(value(off)) : null; return !!whole && has(want, whole, 0, whole.length, 2) && tell({ step, off }); }
          if (!cell(u32(b, vk + 8))) return false;
          let to = at + Math.min(sized, len);
          // Bytes that start with text, as a recent file's name does, are searched to the end of that text.
          if (!text) { let end = at; while (end + 1 < to && (b[end] || b[end + 1])) end += 2; to = end; }
          return has(want, b, at, to, 2) && tell({ step, off });
        };
        // How far under UserAssist a key is. The third, Count, writes the names of its values in ROT13.
        const assists = (step) => (step.up && step.up.assist ? step.up.assist + 1 : nameOf(step).toLowerCase() === "userassist" ? 1 : 0);
        const above = [], stack = [from];
        for (let one = from.up; one; one = one.up) above.unshift(one);
        for (const one of above) one.assist = assists(one);
        let clock = 0;
        const late = () => (++clock & 511) === 0 && Date.now() > until;
        while (stack.length) {
          const step = stack.pop();
          if (late()) { out.stopped = "time"; break; }
          if (!cell(step.off) || len < 0x4c || u16(b, at) !== 0x6b6e) continue;
          const nk = at, named = Math.min(u16(b, nk + 0x48), len - 0x4c), narrow = u16(b, nk + 2) & 0x20 ? 1 : 2, starts = nk + 0x4c;
          out.keys++;
          if (step !== from && (has(want, b, starts, starts + named, narrow) || (part && has(part, b, starts, starts + Math.min(named, part.low.length * narrow), narrow) && chain(step))) && tell({ step })) { out.stopped = "many"; break; }
          if (named === 10 || (step.up && step.up.assist)) step.assist = assists(step);
          const k = { subkeys: u32(b, nk + 0x14), list: u32(b, nk + 0x1c) }, count = u32(b, nk + 0x24);
          if (count && cell(u32(b, nk + 0x28))) {
            const list = at, many = Math.min(count, len >> 2, MOST.values);
            for (let i = 0; i < many && !out.stopped; i++) {
              if (late()) out.stopped = "time";
              else if (matches(u32(b, list + i * 4), step)) out.stopped = "many";
            }
          }
          if (out.stopped) break;
          const kids = [];
          each(k, (off) => {
            const mark = off >>> 3;
            if (late()) { out.stopped = "time"; return true; }
            if (off < n && !(seen[mark >> 3] & (1 << (mark & 7)))) { seen[mark >> 3] |= 1 << (mark & 7); kids.push(off); }
            return false;
          }, MOST.subkeys);
          for (let i = kids.length - 1; i >= 0; i--) stack.push({ off: kids[i], up: step });
        }
        if (!out.stopped && cells > MOST.cells) out.stopped = "tired";
        return out;
      }

      const top = key(u32(b, 0x24), null);
      const find = (path, from) => { let k = from || top; for (const part of path.split("\\")) if (part && k) k = child(k, part); return k; };
      return { root: top, key: find, child: (k, name) => k ? child(k, name) : null, subkeys, values, data, str, strings, num, count,
        text: (vals, name) => str(vals.get(name.toLowerCase())), int: (vals, name) => num(vals.get(name.toLowerCase())),
        raw: (vals, name) => data(vals.get(name.toLowerCase())) || null,
        log: u32(b, 0x1c) !== 0, dirty: u32(b, 4) !== u32(b, 8), short: BASE + size > n, tired: () => cells > MOST.cells,
        at: key, value, hunt, fresh: () => { cells = copied = 0; } };
    }

    // ---- small readers shared by the tables
    // The program in a command line, without its arguments: "C:\a b\c.exe" -k x, or C:\a b\c.exe -k x.
    function program(command) {
      const c = command.trim();
      if (c[0] === '"') { const end = c.indexOf('"', 1); return end > 0 ? c.slice(1, end) : c.slice(1); }
      const found = /^(.+?\.(?:exe|com|bat|cmd|scr|pif|dll|sys|cpl|msi|ps1|vbs|vbe|js|jse|wsf|hta))(?=[\s,]|$)/i.exec(c);
      return found ? found[1] : c.split(/\s+/)[0];
    }
    const rot13 = (s) => s.replace(/[a-z]/gi, (ch) => String.fromCharCode(ch.charCodeAt(0) + (ch.toLowerCase() < "n" ? 13 : -13)));
    const span = (ms) => { const s = Math.round(ms / 1000); return s < 60 ? s + " s" : s < 3600 ? Math.floor(s / 60) + " min " + (s % 60) + " s" : Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min"; };
    // A SYSTEMTIME: year, month, day of the week, day, hour, minute, second, each two bytes. It has no time zone.
    function systemTime(d) {
      if (!d || d.length < 14) return 0;
      const [y, mo, , day, h, mi, s] = [0, 2, 4, 6, 8, 10, 12].map((o) => u16(d, o));
      if (mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || s > 59) return 0;
      const t = Date.UTC(y, mo - 1, day, h, mi, s) / 1000;
      return sane(t) ? t : 0;
    }
    // "03/12/2026 23:40:00", as Amcache writes a date: month first.
    function usDate(text) {
      const m = /^(\d\d)\/(\d\d)\/(\d{4}) (\d\d):(\d\d):(\d\d)$/.exec(text || "");
      const t = m ? Date.UTC(+m[3], +m[1] - 1, +m[2], +m[4], +m[5], +m[6]) / 1000 : 0;
      return sane(t) ? t : 0;
    }
    // Windows writes some folders as a number in UserAssist. The usual ones, as a path people know.
    const FOLDERS = {
      "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "%SystemRoot%\\System32", "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "%SystemRoot%\\SysWOW64",
      "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "%SystemRoot%", "{6D809377-6AF0-444B-8957-A3773F02200E}": "%ProgramFiles%",
      "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": "%ProgramFiles%", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "%ProgramFiles(x86)%",
      "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}": "%ProgramData%", "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
      "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": "%USERPROFILE%", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "%USERPROFILE%\\Desktop",
      "{374DE290-123F-4565-9164-39C4925E467B}": "%USERPROFILE%\\Downloads", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": "%USERPROFILE%\\Documents",
      "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": "%USERPROFILE%\\AppData\\Local", "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": "%USERPROFILE%\\AppData\\Roaming",
      "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
      "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
      "{DFDF76A2-C82A-4D63-906A-5644AC457385}": "%PUBLIC%", "{C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}": "%PUBLIC%\\Desktop",
    };
    const readable = (name) => folders(rot13(name));
    const folders = (name) => name.replace(/^\{[0-9A-F-]{36}\}(?=\\)/i, (id) => FOLDERS[id.toUpperCase()] || id);

    // ---- shell items
    // File Explorer writes down a place as a list of "shell items", one for each step: This PC, then a drive, then
    // a folder. An item is its length in two bytes, a byte for its sort, and then what that sort needs. A list of
    // them ends with a length of zero.
    const ansi = new TextDecoder("windows-1252");
    const PLACES = {
      "{20D04FE0-3AEA-1069-A2D8-08002B30309D}": "This PC", "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}": "Network", "{208D2C60-3AEA-1069-A2D7-08002B30309D}": "Network",
      "{F874310E-B6B7-47DC-BC84-B9E6B38F5903}": "Home", "{679F85CB-0220-4080-B29B-5540CC05AAB6}": "Quick access", "{59031A47-3F72-44A7-89C5-5595FE6B30EE}": "User folder",
      "{645FF040-5081-101B-9F08-00AA002F954E}": "Recycle Bin", "{871C5380-42A0-1069-A2EA-08002B30309D}": "Internet Explorer", "{4336A54D-038B-4685-AB02-99BB52D3FB8B}": "Public",
      "{26EE0668-A00A-44D7-9371-BEB064C98683}": "Control Panel", "{21EC2020-3AEA-1069-A2DD-08002B30309D}": "Control Panel", "{5399E694-6CE5-4D6C-8FCE-1D8870FDCBA0}": "Control Panel",
      "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "Desktop", "{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}": "Desktop",
      "{D3162B92-9365-467A-956B-92703ACA08AF}": "Documents", "{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}": "Documents", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": "Documents", "{450D8FBA-AD25-11D0-98A8-0800361B1103}": "Documents",
      "{088E3905-0323-4B02-9826-5D99428E115F}": "Downloads", "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads", "{885A186E-A440-4ADA-812B-DB871B942259}": "Downloads",
      "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}": "Pictures", "{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}": "Pictures", "{33E28130-4E1E-4676-835A-98395C3BC3BB}": "Pictures",
      "{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}": "Music", "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}": "Music", "{4BD8D571-6D19-48D3-BE97-422220080E43}": "Music",
      "{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}": "Videos", "{A0953C92-50DC-43BF-BE83-3742FED03C9C}": "Videos", "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}": "Videos",
      "{7D83EE9B-2244-4E70-B1F5-5393042AF1E4}": "Downloads", "{F42EE2D3-909F-4907-8871-4C22FC0BF756}": "Documents", "{0DDD015D-B06C-45D5-8C4C-F59713854639}": "Pictures",
      "{A0C69A99-21C8-4671-8703-7934162FCF1D}": "Music", "{35286A68-3C57-41A1-BBB1-0EAE73D76C95}": "Videos",
      "{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}": "3D Objects", "{018D5C66-4533-4307-9B53-224DE2ED1FE6}": "OneDrive", "{A52BBA46-E9E1-435F-B3D9-28DAA648C0F6}": "OneDrive",
      "{031E4825-7B94-4DC3-B131-E946B44C8DD5}": "Libraries", "{7B0DB17D-9CD2-4A93-9733-46CC89022E7C}": "Documents library", "{2112AB0A-C86A-4FFE-A368-0DE96E47012E}": "Music library",
      "{A990AE9F-A03B-4E80-94BC-9912D7504104}": "Pictures library", "{491E922F-5643-4AF4-A7EB-4E7A138D8174}": "Videos library",
      "{323CA680-C24D-4099-B94D-446DD2D7249E}": "Favorites", "{22877A6D-37A1-461A-91B0-DBDA5AAEBC99}": "Recent places", "{8E908FC9-BECC-40F6-915B-F4CA0E70D03D}": "Network and Sharing Center",
      "{7007ACC7-3202-11D1-AAD2-00805FC1270E}": "Network Connections", "{2227A280-3AEA-1069-A2DE-08002B30309D}": "Printers", "{A8A91A66-3A7D-4424-8D24-04E180695C7A}": "Devices and Printers",
      "{7B81BE6A-CE2B-4676-A29E-EB907A5126C5}": "Programs and Features", "{BB06C0E4-D293-4F75-8A90-CB05B6477EEE}": "System", "{D20EA4E1-3957-11D2-A40B-0C5020524153}": "Administrative Tools",
      "{60632754-C523-4B62-B45C-4172DA012619}": "User Accounts",
    };
    const PANELS = ["All Control Panel Items", "Appearance and Personalization", "Hardware and Sound", "Network and Internet", "Sound, Speech and Audio Devices", "System and Security",
      "Clock and Region", "Ease of Access", "Programs", "User Accounts"];
    const NAMELESS = "an item Trawl cannot name";
    const clean = (s) => s.replace(/[\x00-\x1f\x7f]/g, "").trim();
    // A web or FTP address can carry a password, "ftp://name:password@host": it is taken out before anything is kept.
    const noPassword = (s) => s.replace(/^([a-z][a-z0-9+.-]*:\/\/[^/?#:@]*):[^/?#]*@/i, "$1@");
    function guid(b, o) {
      const x = (from, to) => { let s = ""; for (let i = from; i < to; i++) s += b[o + i].toString(16).padStart(2, "0"); return s; };
      const back = (from, to) => { let s = ""; for (let i = to - 1; i >= from; i--) s += b[o + i].toString(16).padStart(2, "0"); return s; };
      return `{${back(0, 4)}-${back(4, 6)}-${back(6, 8)}-${x(8, 10)}-${x(10, 16)}}`.toUpperCase();
    }
    // Text up to its closing zero, or to the end of the item: one byte a letter, or two.
    const narrowAt = (b, o, end) => { let to = o; while (to < end && b[to]) to++; return clean(ansi.decode(b.subarray(o, to))); };
    const wideAt = (b, o, end) => { let to = o; while (to + 1 < end && (b[to] || b[to + 1])) to += 2; return to > o ? clean(wide(b, o, to)) : ""; };
    // A date and time as FAT keeps them, two bytes each: to the nearest two seconds, and in UTC here.
    function fatTime(b, o) {
      const d = u16(b, o), c = u16(b, o + 2), mo = (d >> 5) & 15, day = d & 31, h = c >> 11, mi = (c >> 5) & 63, s = (c & 31) * 2;
      if (mo < 1 || mo > 12 || day < 1 || h > 23 || mi > 59 || s > 59) return 0;
      const t = Date.UTC(1980 + (d >> 9), mo - 1, day, h, mi, s) / 1000;
      return sane(t) ? t : 0;
    }
    // The longest text in an item of a sort that is not known, leaving out dates, numbers of things and device names.
    function longest(b, from, end) {
      const raw = String.fromCharCode.apply(null, b.subarray(from, Math.min(end, from + MOST.item)));
      const good = (s) => /[\p{L}\p{N}]{3}/u.test(s) && /^[\p{L}\p{N}\p{P}\p{S}\p{Zs}]+$/u.test(s) && !/^(?:\{?[0-9a-f]{8}-|::\{|\\\\[?.]\\|@|SID-|1SPS|CFSF|\d{1,4}[/.-]\d)/i.test(s);
      const most = (all) => all.map(clean).filter(good).reduce((best, s) => s.length > best.length ? s : best, "");
      const two = (raw.match(/(?:[\x20-\x7e\xa0-\xff]\x00|[\x00-\xff][\x01-\x05]){3,}/g) || []).map((s) => utf16.decode(Uint8Array.from(s, (c) => c.charCodeAt(0))));
      return most(two) || most(raw.match(/[\x20-\x7e]{4,}/g) || []);
    }
    // One item, from its length to its end: { name, whole, place, onDisk, made, changed, opened }. `whole` is a name that
    // is a full path by itself (a drive or a share), `place` one of the named places, `onDisk` a file or folder.
    function shellItem(b, from, end) {
      const n = end - from, type = n > 2 ? b[from + 2] : 0, sort = type & 0x70, mark = n >= 10 ? u32(b, from + 6) : 0;
      const drive = (o) => { const m = o + 2 <= end ? /^[A-Za-z]:/.exec(narrowAt(b, o, Math.min(end, o + 4))) : null; return m ? { name: m[0].toUpperCase() + "\\", whole: true } : null; };
      const named = (o) => { const id = o + 16 <= end ? guid(b, o) : "", name = PLACES[id] || FOLDERS[id] || ""; return name ? { name, place: true } : null; };
      const unknown = () => ({ name: noPassword(longest(b, from + 3, end)) });
      // Inside a zip file, whatever its sort: a date in words (or "N/A") at 36, later the lengths of the name and of the
      // folder it is in, then the name. Newer Windows has them eight bytes further on.
      if (n > 90 && /^(?:N\/A|\d.*\d.*)$/.test(wideAt(b, from + 36, Math.min(end, from + 76)))) for (const at of [84, 76]) {
        const name = n > at + 10 ? wideAt(b, from + at + 8, end) : "";
        if (name && u32(b, from + at) === name.length) return { name };
      }
      if (type === 0x1f) {
        if (mark === 0xf5a6b710) return drive(from + 13) || unknown(); // a drive shown beside This PC and not in it
        if (mark === 0x23a3dfd5) return { name: "Search results", place: true };
        return named(from + 4) || { name: "" };
      }
      if (sort === 0x20) return drive(from + 3) || named(from + 4) || unknown();
      if ((sort === 0x30 && n > 16) || (type === 0x74 && n > 26 && mark === 0x46534643)) { // "CFSF": the same, wrapped in another
        const at = from + (type === 0x74 ? 12 : 2), out = { name: "", onDisk: true, made: 0, changed: fatTime(b, at + 6), opened: 0 };
        // The long name and two more times are in a block marked BEEF0004 after the short name.
        for (let p = at + 16, stop = Math.min(end, from + MOST.item); p + 14 <= stop; p += 2) {
          if (u32(b, p) !== 0xbeef0004) continue;
          const version = u16(b, p - 2);
          out.made = fatTime(b, p + 4);
          out.opened = fatTime(b, p + 8);
          out.name = wideAt(b, p - 4 + (version >= 9 ? 46 : version === 8 ? 42 : version === 7 ? 38 : 20), end);
          break;
        }
        if (!out.name) out.name = b[at] & 4 ? wideAt(b, at + 12, end) : narrowAt(b, at + 12, end);
        return out;
      }
      if (sort === 0x40) {
        const name = n > 5 ? narrowAt(b, from + 5, end) : "";
        return name ? { name, whole: name.startsWith("\\\\") } : unknown();
      }
      // An FTP site: its host, account and password one after another, so only the host's own place is looked at.
      if (type === 0x61) {
        const long = n > 46 ? u32(b, from + 42) : 0, to = Math.min(end, from + 46 + long), two = b[from + 3] & 0x80;
        const host = long && long < 1024 ? noPassword(two ? wideAt(b, from + 46, to) : narrowAt(b, from + 46, to)) : "";
        return { name: host, whole: !!host };
      }
      if (type === 0x71) return named(from + 14) || { name: "" };
      if (type < 2 && n >= 12 && u32(b, from + 4) === 0x39de2184) return { name: u32(b, from + 8) ? PANELS[u32(b, from + 8)] || "" : PANELS[0] };
      if (mark === 0x23febbee) return named(from + 14) || { name: "" };
      return unknown();
    }
    // The path once a step is added to it. A drive or a share starts it again, and so does a named place in This PC.
    function step(path, item) {
      const name = item.name || NAMELESS;
      if (item.whole || (item.place && path === "This PC")) return name;
      if (!path) return item.onDisk ? "Desktop\\" + name : name; // the list starts at the desktop
      return path.replace(/\\$/, "") + "\\" + name;
    }
    // A list of items as a path, "" when there are none.
    function placeOf(b, from, x) {
      let path = "";
      for (let o = from, i = 0; i < MOST.deep && o + 3 <= b.length; i++) {
        const n = u16(b, o);
        if (n < 3 || o + n > b.length) break;
        const item = shellItem(b, o, o + n);
        if (!item.name) x.nameless++;
        path = step(path, item);
        o += n;
      }
      return path;
    }
    const away = (path) => /^\\\\/.test(path) || (/^[a-z]:/i.test(path) && !/^c:/i.test(path));
    // The names of a key's numbered values, newest first by MRUListEx, then any it leaves out. `first` is how many it gave.
    function newestFirst(h, v) {
      const order = h.raw(v, "MRUListEx") || [], seen = new Set();
      for (let o = 0; o + 4 <= order.length && u32(order, o) !== NONE; o += 4) { const name = String(u32(order, o)); if (v.has(name)) seen.add(name); }
      const first = seen.size;
      for (const name of v.keys()) if (/^\d+$/.test(name)) seen.add(name);
      return { names: [...seen], first };
    }

    // ShellBags: the folders an account opened in File Explorer. A key is a folder, each of its numbered values an item
    // in it, and the subkey of the same number that item's own folder. A key is written when the newest of its items
    // changes, so its time is that item's; for the others Windows keeps no time of a visit.
    function bags(x) {
      const h = x.h, base = x.hive === "UsrClass.dat" ? "Local Settings\\Software\\Microsoft\\Windows\\" : "Software\\Microsoft\\Windows\\", rows = [];
      let seen = 0, nameless = 0, from = null;
      function walk(k, path, depth) {
        const v = h.values(k), { names, first } = newestFirst(h, v), kids = new Map();
        for (const kid of h.subkeys(k, MOST.keys)) kids.set(kid.name, kid);
        names.forEach((name, i) => {
          const d = seen < MOST.folders ? h.raw(v, name) : null, n = d && d.length > 2 ? u16(d, 0) : 0;
          if (n < 3) return;
          const item = shellItem(d, 0, Math.min(n, d.length)), here = step(path, item), newest = first > 0 && i === 0, drive = away(here) && here[0] !== "\\" ? `On drive ${here[0]}. ` : "";
          seen++;
          if (!item.name) nameless++;
          const own = item.opened || item.changed || 0, t = newest && k.t ? k.t : own;
          x.event({ t, kind: "browsed", what: "Folder opened in File Explorer", who: x.who, path: here, from: x.from(k, name), visit: newest && !!k.t,
            detail: drive + (newest && k.t ? `The folder opened most recently ${path ? "in " + path : "at the top level"}. The time is when Windows last wrote that down`
              : `Not the time of a visit: it is when the folder itself was last ${item.opened ? "accessed" : "modified"}, as noted here. When it was opened was not kept`) });
          rows.push({ t: newest ? k.t : 0, text: here, note: away(here) ? "On a removable or network drive" : "" });
          const kid = kids.get(name);
          if (kid && depth < MOST.deep) walk(kid, here, depth + 1);
        });
      }
      for (const place of ["Shell\\BagMRU", "ShellNoRoam\\BagMRU"]) {
        const k = h.key(base + place);
        if (k) { from = from || k; walk(k, "", 0); }
      }
      if (!seen) return;
      if (seen >= MOST.folders) x.note(`Only the first ${thousands(MOST.folders)} folders opened in File Explorer were read: the hive has more.`);
      if (nameless) x.note(`${thousands(nameless)} of the ${thousands(seen)} folders opened in File Explorer could not be named: Windows wrote them in a way Trawl does not know.`);
      x.out.counts = [["Folders opened in File Explorer", seen], ["Folders that could not be named", nameless]];
      const once = new Map();
      for (const row of rows.sort((a, b) => b.t - a.t)) if (!once.has(row.text)) once.set(row.text, { text: row.text, note: row.note });
      x.out.lists.push({ title: "Folders opened in File Explorer", who: x.who, from: x.from(from), t: rows[0].t, rows: [...once.values()].slice(0, MOST.rows) });
    }

    // ---- SYSTEM
    // Most of SYSTEM is under a control set, and Select\Current says which one the machine last ran with.
    const currentSet = (h) => { const n = h.int(h.values(h.key("Select")), "Current"); return n ? "ControlSet" + String(n).padStart(3, "0") : ""; };
    function controlSet(x) {
      const h = x.h, select = h.key("Select"), said = currentSet(h);
      x.ccs = said && h.key(said) ? said : ["ControlSet001", "ControlSet002", "ControlSet003"].find((name) => h.key(name)) || "";
      if (x.ccs && x.ccs === said) x.fact("Current control set", said, x.from(select, "Current"));
      else if (x.ccs) x.note(`The hive does not say which control set is the current one, so ${x.ccs} was read.`);
    }

    // Minutes to add to the machine's clock time to get UTC, as it stood when the machine last ran.
    function zone(x) {
      const h = x.h, v = h.values(h.key(x.ccs + "\\Control\\TimeZoneInformation")), bias = h.int(v, "ActiveTimeBias");
      if (x.ccs && bias !== null) x.out.zone = { bias: bias | 0, name: h.text(v, "TimeZoneKeyName") || h.text(v, "StandardName") };
    }

    const offset = (bias) => "UTC" + (bias > 0 ? "-" : "+") + String(Math.floor(Math.abs(bias) / 60)).padStart(2, "0") + ":" + String(Math.abs(bias) % 60).padStart(2, "0");
    const CURRENT = "Microsoft\\Windows NT\\CurrentVersion";
    // One fact a row: its label, its key (CCS is the current control set), what to say of the key's values,
    // and the value to name as where it was read. A row that says "" is left out.
    const FACTS = {
      SYSTEM: [
        ["Computer name", "CCS\\Control\\ComputerName\\ComputerName", (h, v) => h.text(v, "ComputerName"), "ComputerName"],
        ["Time zone", "CCS\\Control\\TimeZoneInformation", (h, v) => {
          const key = h.text(v, "TimeZoneKeyName") || h.text(v, "StandardName"), name = key[0] === "@" ? "" : key;
          const bias = h.int(v, "Bias"), active = h.int(v, "ActiveTimeBias"); // minutes to add to local time to get UTC
          const usual = bias === null ? "" : offset(bias | 0), now = active === null || active === bias ? "" : offset(active | 0) + " with daylight saving, in use when the machine last ran";
          return [name, [usual, now].filter(Boolean).join("; ")].filter(Boolean).join(", ");
        }, "TimeZoneKeyName"],
        ["Last shut down", "CCS\\Control\\Windows", (h, v) => { const d = h.raw(v, "ShutdownTime"), t = d && d.length >= 8 ? fileTime(d, 0) : 0; return t ? stamp(t) : ""; }, "ShutdownTime"],
        ["Remote Desktop", "CCS\\Control\\Terminal Server", (h, v, x) => {
          const off = h.int(v, "fDenyTSConnections"), port = h.int(h.values(h.key(x.ccs + "\\Control\\Terminal Server\\WinStations\\RDP-Tcp")), "PortNumber");
          if (off === null) return "";
          const odd = port && port !== 3389 ? " (the usual is 3389)" : "";
          return off ? "Off" + (odd ? `, with its port set to ${port}${odd}` : "") : "On" + (port ? `, port ${port}${odd}` : "");
        }, "fDenyTSConnections"],
        ["Windows Firewall", "CCS\\Services\\SharedAccess\\Parameters\\FirewallPolicy", (h, v, x, k) =>
          [["DomainProfile", "Domain"], ["StandardProfile", "Private"], ["PublicProfile", "Public"]].map(([name, word]) => {
            const on = h.int(h.values(h.child(k, name)), "EnableFirewall");
            return on === null ? "" : word + ": " + (on ? "on" : "off");
          }).filter(Boolean).join(", "), ""],
      ],
      SOFTWARE: [
        ["Windows", CURRENT, (h, v) => {
          const name = h.text(v, "ProductName"), build = +h.text(v, "CurrentBuildNumber") || +h.text(v, "CurrentBuild") || 0;
          // Windows 11 still calls itself Windows 10 here: the build number is what tells them apart.
          return build >= 22000 && /^Windows 10\b/.test(name) ? name.replace("Windows 10", "Windows 11") + ` (the hive says "${name}", as Windows 11 does)` : name;
        }, "ProductName"],
        ["Windows version", CURRENT, (h, v) => h.text(v, "DisplayVersion") || h.text(v, "ReleaseId") || [h.text(v, "CurrentVersion"), h.text(v, "CSDVersion")].filter(Boolean).join(" "), "DisplayVersion"],
        ["Windows build", CURRENT, (h, v) => { const build = h.text(v, "CurrentBuildNumber") || h.text(v, "CurrentBuild"), patch = h.int(v, "UBR"); return build + (build && patch ? "." + patch : ""); }, "CurrentBuildNumber"],
        ["Windows installed", CURRENT, (h, v) => { const t = h.int(v, "InstallDate"); return t && sane(t) ? stamp(t) : ""; }, "InstallDate"],
        ["Registered owner", CURRENT, (h, v) => h.text(v, "RegisteredOwner"), "RegisteredOwner"],
      ],
    };
    function facts(x) {
      for (const [label, place, say, value] of FACTS[x.hive] || []) {
        if (place.startsWith("CCS") && !x.ccs) continue;
        const k = x.h.key(place.replace(/^CCS/, x.ccs));
        const said = k ? say(x.h, x.h.values(k), x, k) : "";
        if (said) x.fact(label, said, x.from(k, value));
      }
    }

    const STARTS = ["at boot, by the boot loader", "at boot, by Windows", "by itself when Windows starts", "when it is asked for", "never: it is turned off"];
    function services(x) {
      const h = x.h;
      for (const k of x.some(h.key(x.ccs + "\\Services"), MOST.services, "services")) {
        const v = h.values(k), image = h.text(v, "ImagePath");
        if (!image) continue;
        const type = h.int(v, "Type") || 0, start = h.int(v, "Start"), account = h.text(v, "ObjectName"), shown = h.text(v, "DisplayName");
        const dll = h.text(h.values(h.child(k, "Parameters")), "ServiceDll"), driver = (type & 0xf) && !(type & 0x130);
        const said = [k.name + (shown && shown[0] !== "@" && shown !== k.name ? ` (${shown})` : "") + ": starts " + (STARTS[start] || "in a way that is not known"),
          account && "runs as " + account, dll && "loads " + dll].filter(Boolean).join(", ");
        x.event({ t: k.t, kind: "service", what: driver ? "Driver set up or changed" : "Service set up or changed", who: account, path: driver ? image.trim().replace(/^"([^"]*)"$/, "$1") : program(image), command: image, // a driver takes no arguments, so all of it is its file
          detail: said + ". The time is when its key last changed", from: x.from(k) });
      }
    }

    // A USB drive is Enum\USBSTOR\<what it is>\<its serial number>. Windows 8 and later keep three times with it.
    const USB_TIMES = [["0064", "USB drive first plugged in"], ["0066", "USB drive last plugged in"], ["0067", "USB drive last unplugged"]];
    function usb(x) {
      const h = x.h;
      for (const sort of x.some(h.key(x.ccs + "\\Enum\\USBSTOR"), MOST.devices, "kinds of USB drive")) {
        const part = (tag) => { const m = new RegExp("(?:^|&)" + tag + "_([^&]*)", "i").exec(sort.name); return m ? m[1].replace(/_/g, " ").trim() : ""; };
        const vendor = part("Ven"), product = part("Prod"), version = part("Rev");
        for (const device of h.subkeys(sort, 200)) {
          // A serial number whose second letter is "&" was made up by Windows: the drive has none of its own.
          const serial = device.name.replace(/&\d+$/, ""), own = device.name[1] !== "&";
          const name = [vendor, product].filter(Boolean).join(" ") || h.text(h.values(device), "FriendlyName") || sort.name;
          const said = name + (version ? ", version " + version : "") + ", serial number " + serial + (own ? "" : " (made up by Windows: the drive has none of its own)");
          const times = h.child(h.child(device, "Properties"), "{83da6326-97a6-4088-9453-a1923f573b29}");
          let found = 0;
          for (const [id, what] of USB_TIMES) {
            // Windows 7 has the same numbers written longer, with the time one key further down.
            const k = h.child(times, id) || h.child(h.child(times, "0000" + id), "00000000"), v = h.values(k);
            const d = h.raw(v, "") || h.raw(v, "Data"), t = d && d.length >= 8 ? fileTime(d, 0) : 0;
            if (!t) continue;
            found++;
            x.event({ t, kind: "usb", what, detail: said, from: x.from(k), vendor, product, serial });
          }
          if (!found) x.event({ t: device.t, kind: "usb", what: "USB drive's record last changed", detail: said + ". Its plug-in times are not in the hive, so this is when its key last changed", from: x.from(device), vendor, product, serial });
        }
      }
    }

    // BAM keeps, for each account, the last time each program ran. The first eight bytes of a value are that time.
    function bam(x) {
      const h = x.h;
      let kept = 0;
      for (const place of ["\\Services\\bam\\State\\UserSettings", "\\Services\\bam\\UserSettings"]) {
        for (const account of h.subkeys(h.key(x.ccs + place), 500)) {
          for (const v of h.values(account).values()) {
            if (v.type !== BINARY || v.size < 8 || kept >= MOST.programs) continue;
            const d = h.data(v), t = d && d.length >= 8 ? fileTime(d, 0) : 0;
            if (t) kept += x.program({ path: v.name, by: "bam", who: account.name, last: t, from: x.from(account) });
          }
        }
      }
    }

    // ShimCache is one value listing files Windows looked at for compatibility, newest first, each with the
    // time the file itself was last changed. Being listed does not show a file ran. Windows writes the list
    // out when it shuts down.
    function shimCache(x) {
      const h = x.h, k = h.key(x.ccs + "\\Control\\Session Manager\\AppCompatCache"), d = h.raw(h.values(k), "AppCompatCache");
      if (!d || d.length < 52) return;
      const tag = (o) => o + 4 <= d.length ? String.fromCharCode(d[o], d[o + 1], d[o + 2], d[o + 3]) : "";
      // Windows 10 and 11 start with the length of the header (48 or 52); Windows 8 has 128 bytes before the first entry.
      const first = u32(d, 0), eight = first === 128 && (tag(128) === "10ts" || tag(128) === "00ts");
      if (!eight && !(first >= 48 && first < 128 && tag(first) === "10ts")) {
        // Windows XP, Vista and 7 start theirs with a number of their own.
        const old = [0xdeadbeef, 0xbadc0ffe, 0xbadc0fee].includes(first);
        x.note(`The list of files Windows checked for compatibility (ShimCache) is in a layout ${old ? "from before Windows 8" : "that is not known"}, which is not read.`);
        return;
      }
      const found = [];
      for (let p = eight ? 128 : first; p + 14 <= d.length && found.length < MOST.entries;) {
        if (tag(p) !== "10ts" && tag(p) !== "00ts") break;
        const next = p + 12 + u32(d, p + 8), named = u16(d, p + 12);
        let q = p + 14 + named;
        if (next > d.length || q > next) break;
        const path = wide(d, p + 14, q).replace(/^\\\?\?\\/, "");
        if (eight && q + 2 <= next) q += 2 + u16(d, q) + 8; // the name of its package, then two sets of flags
        found.push([path, q + 8 <= next ? fileTime(d, q) : 0]);
        p = next;
      }
      found.forEach(([path, changed], i) => {
        if (!path || path.includes("\t")) return; // a Store app, which is listed by its package and not as a file
        const said = [{ label: "Place in the list", value: `${i + 1} of ${found.length}, newest first` }];
        if (changed) said.unshift({ label: "File last changed", value: stamp(changed) });
        x.program({ path, by: "shimcache", facts: said, from: x.from(k, "AppCompatCache"), modified: changed });
      });
    }

    // ---- SOFTWARE, and the same keys under Software in an account's own hive
    function profiles(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key(CURRENT + "\\ProfileList"), MOST.keys)) {
        const folder = h.text(h.values(k), "ProfileImagePath"), name = folder.split("\\").pop();
        if (!folder || !/^S-1-(?:5-21|12-1)-/i.test(k.name)) continue; // Windows' own three accounts are left out
        x.fact("Account", `${name}: ${k.name}, folder ${folder}`, x.from(k, "ProfileImagePath"));
        x.out.accounts.push({ sid: k.name.toUpperCase(), name: "", folder: name });
      }
    }

    const RUN = "Microsoft\\Windows\\CurrentVersion\\";
    const AUTOSTART = [[RUN + "Run", "Set to start at every sign-in"], [RUN + "RunOnce", "Set to start once, at the next sign-in"], [RUN + "Policies\\Explorer\\Run", "Set to start at every sign-in"]];
    const BOTH = ["", "WOW6432Node\\"]; // 32-bit programs on 64-bit Windows have their own copy of some keys
    function autostarts(x) {
      const h = x.h;
      for (const [place, what] of AUTOSTART) for (const wow of BOTH) {
        const k = h.key(x.soft + wow + place);
        for (const v of h.values(k).values()) {
          const command = h.str(v);
          if (command) x.event({ t: k.t, kind: "autostart", what, who: x.who, path: program(command), command,
            detail: `Named "${v.name}". The time is when the ${k.name} key last changed, shared by every entry in it`, from: x.from(k, v.name) });
        }
      }
    }
    // Winlogon starts Userinit at sign-in, and then the Shell. Anything but the usual two is worth a look.
    const USUAL = { Shell: /^explorer\.exe$/i, Userinit: /^(?:(?:[a-z]:\\windows|%systemroot%|%windir%)\\system32\\)?userinit\.exe$/i };
    function winlogon(x) {
      const h = x.h, k = h.key(x.soft + CURRENT + "\\Winlogon"), v = h.values(k);
      for (const name of ["Shell", "Userinit"]) {
        const set = h.text(v, name), odd = set.split(",").map((s) => s.trim()).filter((s) => s && !USUAL[name].test(s));
        if (odd.length) x.event({ t: k.t, kind: "autostart", what: name === "Shell" ? "Windows shell changed from the usual" : "Sign-in program changed from the usual", who: x.who,
          path: program(odd[0]), command: set, detail: `Winlogon ${name} is usually ${name === "Shell" ? "explorer.exe" : "userinit.exe"} alone. The time is when the Winlogon key last changed, shared by every value in it`, from: x.from(k, name) });
      }
    }
    function debuggers(x) {
      const h = x.h;
      for (const wow of BOTH) for (const k of h.subkeys(h.key(wow + CURRENT + "\\Image File Execution Options"), MOST.keys)) {
        const command = h.text(h.values(k), "Debugger");
        if (command) x.event({ t: k.t, kind: "autostart", what: "Set to start in place of another program", path: program(command), command,
          detail: `Starts whenever ${k.name} is started (its Debugger). The time is when the ${k.name} key last changed`, from: x.from(k, "Debugger") });
      }
    }
    function installed(x) {
      const h = x.h;
      for (const wow of BOTH) for (const k of x.some(h.key(x.soft + wow + RUN + "Uninstall"), MOST.keys, "installed programs")) {
        const v = h.values(k), name = h.text(v, "DisplayName"), version = h.text(v, "DisplayVersion"), maker = h.text(v, "Publisher"), day = /^(\d{4})(\d\d)(\d\d)$/.exec(h.text(v, "InstallDate"));
        if (!name) continue;
        const said = [name + (version && !name.includes(version) ? " " + version : ""), maker && "by " + maker, day && `install date ${day[1]}-${day[2]}-${day[3]}`].filter(Boolean).join(", ");
        x.event({ t: k.t, kind: "installed", what: "Program installed or updated", who: x.who, path: h.text(v, "InstallLocation"), detail: said + ". The time is when its uninstall key last changed", from: x.from(k) });
      }
    }

    const DEFENDER = ["Microsoft\\Windows Defender", "Policies\\Microsoft\\Windows Defender"];
    const EXCLUDED = [["Paths", "File or folder left out of virus scans"], ["Extensions", "File type left out of virus scans"], ["Processes", "Program left out of virus scans"]];
    const TURNED_OFF = [["", "DisableAntiSpyware", "Windows Defender turned off"], ["", "DisableAntiVirus", "Windows Defender turned off"],
      ["\\Real-Time Protection", "DisableRealtimeMonitoring", "Defender's real-time protection turned off"],
      ["\\Real-Time Protection", "DisableBehaviorMonitoring", "Defender's watching of what programs do turned off"],
      ["\\Real-Time Protection", "DisableOnAccessProtection", "Defender's checking of files as they are opened turned off"],
      ["\\Real-Time Protection", "DisableScanOnRealtimeEnable", "Defender's checking of running programs turned off"],
      ["\\Real-Time Protection", "DisableIOAVProtection", "Defender's checking of downloads turned off"]];
    function defender(x) {
      const h = x.h;
      for (const base of DEFENDER) {
        const how = base.startsWith("Policies") ? ", set as a policy" : "";
        for (const [list, what] of EXCLUDED) {
          const k = h.key(base + "\\Exclusions\\" + list);
          for (const v of h.values(k).values()) if (v.name) x.event({ t: k.t, kind: "defender-exclusion", what, path: list === "Extensions" ? "" : v.name,
            detail: `${v.name}${how}. The time is when this list last changed, shared by every entry in it`, from: x.from(k, v.name) });
        }
        for (const [under, value, what] of TURNED_OFF) {
          const k = h.key(base + under);
          if (h.int(h.values(k), value)) x.event({ t: k.t, kind: "defender-off", what, detail: `${value} is set${how}. The time is when its key last changed, shared by every value in it`, from: x.from(k, value) });
        }
      }
    }

    // Each network the machine joined, with the first and last time. The times are written as the machine's
    // clock showed them, with no time zone, so they are marked `local` and are not UTC.
    const NETWORKS = { 6: "wired", 23: "VPN", 71: "wireless", 243: "mobile" }, TRUST = ["public", "private", "domain"];
    function networks(x) {
      const h = x.h, base = CURRENT + "\\NetworkList", gateway = new Map();
      for (const sort of ["Unmanaged", "Managed"]) for (const k of h.subkeys(h.key(base + "\\Signatures\\" + sort), MOST.keys)) {
        const v = h.values(k), mac = h.raw(v, "DefaultGatewayMac");
        if (mac && mac.length === 6) gateway.set(h.text(v, "ProfileGuid").toLowerCase(), Array.from(mac, (c) => c.toString(16).toUpperCase().padStart(2, "0")).join("-"));
      }
      for (const k of h.subkeys(h.key(base + "\\Profiles"), MOST.keys)) {
        const v = h.values(k), name = h.text(v, "ProfileName") || h.text(v, "Description"), mac = gateway.get(k.name.toLowerCase());
        const sort = [NETWORKS[h.int(v, "NameType")], TRUST[h.int(v, "Category")]].filter(Boolean).join(", ");
        const said = name + (sort ? ` (${sort})` : "") + (mac ? ", router " + mac : "") + ". The time is the machine's own clock time, not UTC";
        for (const [value, what] of [["DateCreated", "Network first joined"], ["DateLastConnected", "Network last joined"]]) {
          const t = name ? systemTime(h.raw(v, value)) : 0;
          if (t) x.event({ t, kind: "network", what, detail: said, from: x.from(k, value), local: true });
        }
      }
    }

    // ---- an account's own hive: NTUSER.DAT
    // UserAssist counts the programs and shortcuts an account started from the desktop, Start menu or Explorer.
    // Names are written in ROT13. From Windows 7 a value is 72 bytes: runs at 4, focus count at 8, focus time at 12, last run at 60.
    function userAssist(x) {
      const h = x.h;
      let kept = 0;
      for (const id of h.subkeys(h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"), 50)) {
        const k = h.child(id, "Count"), shortcuts = id.name.toUpperCase() === "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}";
        for (const v of h.values(k).values()) {
          const name = rot13(v.name), d = v.type === BINARY && v.size >= 72 && !/^UEME_/.test(name) && kept < MOST.programs ? h.data(v) : null;
          if (!d || d.length < 72) continue;
          const count = u32(d, 4), focus = u32(d, 8), front = u32(d, 12), last = fileTime(d, 60), path = folders(name), said = [];
          if (!count && !front && !last) continue;
          if (front) said.push({ label: "Time in front", value: span(front) });
          if (focus) said.push({ label: "Times brought to the front", value: String(focus) });
          if (shortcuts) said.push({ label: "Started from", value: "a shortcut" });
          if (path !== name) said.push({ label: "Written in the hive as", value: name });
          kept += x.program({ path, by: "userassist", who: x.who, last, count, facts: said, from: x.from(k, v.name) });
        }
      }
    }
    function rdpOut(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key("Software\\Microsoft\\Terminal Server Client\\Servers"), MOST.entries)) {
        const as = h.text(h.values(k), "UsernameHint");
        x.event({ t: k.t, kind: "rdp-out", what: "Connected out by Remote Desktop", who: x.who, detail: `To ${k.name}${as ? ", signing in as " + as : ""}. The time is when this computer's entry last changed`, from: x.from(k), host: k.name });
      }
    }
    function shares(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key("Software\\" + RUN + "Explorer\\MountPoints2"), MOST.entries)) {
        if (k.name.startsWith("##")) x.event({ t: k.t, kind: "share", what: "Network share used", who: x.who, path: k.name.replace(/#/g, "\\"), detail: "The time is when the share's entry last changed", from: x.from(k) });
      }
    }

    // Lists with an order but no time each. A row: the title, the key under Software, and how the key keeps its order.
    const byNumber = (pattern) => (h, k, v) => [...v.values()].map((one) => [pattern.exec(one.name), one]).filter(([m]) => m).sort((a, b) => a[0][1] - b[0][1]).map(([, one]) => h.str(one));
    // MRUList is the value names, newest first, a letter each: "cab".
    const byLetters = (h, k, v) => [...h.text(v, "MRUList")].map((letter) => h.text(v, letter).replace(/\\1$/, ""));
    // MRUListEx is the value names as numbers, newest first, ending with -1. Each value starts with its text.
    const byList = (h, k, v) => {
      const order = h.raw(v, "MRUListEx") || [], out = [];
      for (let o = 0; o + 4 <= order.length && out.length < MOST.rows && u32(order, o) !== NONE; o += 4) {
        const d = h.raw(v, String(u32(order, o)));
        let end = 0;
        while (d && end + 1 < d.length && (d[end] || d[end + 1])) end += 2;
        if (d) out.push(wide(d, 0, end));
      }
      return out;
    };
    const inOne = (value) => (h, k, v) => h.strings(v.get(value.toLowerCase()));
    const unescaped = (name) => name.replace(/%([0-9A-F]{2})/gi, (all, hex) => String.fromCharCode(parseInt(hex, 16)));
    // A saved connection is a key. Only where it goes is read, never a saved password.
    const connections = (h, k) => h.subkeys(k, MOST.entries).sort((a, b) => b.t - a.t).map((one) => {
      const v = h.values(one), host = h.text(v, "HostName"), user = h.text(v, "UserName"), port = h.int(v, "PortNumber");
      return { text: unescaped(one.name), note: [(user ? user + "@" : "") + host + (host && port ? ", port " + port : ""), one.t ? "last changed " + stamp(one.t) : ""].filter(Boolean).join("; ") };
    });
    // PuTTY keeps a server's key the first time it connects: "ssh-ed25519@22:fs02.example.org".
    const hostKeys = (h, k, v) => [...new Set([...v.values()].map((one) => { const m = /^[^@]*@(\d+):(.+)$/.exec(one.name); return m ? `${m[2]}, port ${m[1]}` : one.name; }))];
    const EXPLORER = RUN + "Explorer\\";
    const LISTS = [
      ["Typed into the Run box", EXPLORER + "RunMRU", byLetters],
      ["Typed into File Explorer's address bar", EXPLORER + "TypedPaths", byNumber(/^url(\d+)$/i)],
      ["Files opened lately (names only)", EXPLORER + "RecentDocs", byList],
      ["Folders opened lately (names only)", EXPLORER + "RecentDocs\\Folder", byList],
      ["Searched for in File Explorer", EXPLORER + "WordWheelQuery", byList],
      ["Remote Desktop: computers typed in", "Microsoft\\Terminal Server Client\\Default", byNumber(/^MRU(\d+)$/i)],
      ["7-Zip: archives made", "7-Zip\\Compression", inOne("ArcHistory")],
      ["7-Zip: folders unpacked into", "7-Zip\\Extraction", inOne("PathHistory")],
      ["7-Zip: folders copied or moved to", "7-Zip\\FM", inOne("CopyHistory")],
      ["7-Zip: folders looked at", "7-Zip\\FM", inOne("FolderHistory")],
      ["WinRAR: archives opened or made", "WinRAR\\ArcHistory", byNumber(/^(\d+)$/)],
      ["WinRAR: names given to new archives", "WinRAR\\DialogEditHistory\\ArcName", byNumber(/^(\d+)$/)],
      ["WinRAR: folders unpacked into", "WinRAR\\DialogEditHistory\\ExtrPath", byNumber(/^(\d+)$/)],
      ["PuTTY: saved connections", "SimonTatham\\PuTTY\\Sessions", connections],
      ["PuTTY: servers connected to", "SimonTatham\\PuTTY\\SshHostKeys", hostKeys],
      ["WinSCP: saved connections", "Martin Prikryl\\WinSCP 2\\Sessions", connections],
    ];
    function lists(x) {
      for (const [title, place, rows] of LISTS) {
        const k = x.h.key("Software\\" + place);
        const found = k ? rows(x.h, k, x.h.values(k)).filter((row) => row && (row.text || typeof row === "string")).slice(0, MOST.rows) : [];
        if (found.length) x.out.lists.push({ title, who: x.who, from: x.from(k), t: k.t, rows: found });
      }
    }

    // What was typed into Internet Explorer's address bar, newest first. Later versions keep a time for each beside it.
    function typed(x) {
      const h = x.h, k = h.key("Software\\Microsoft\\Internet Explorer\\TypedURLs"), v = h.values(k), when = h.values(h.key("Software\\Microsoft\\Internet Explorer\\TypedURLsTime"));
      const rows = [...v.values()].map((one) => [/^url(\d+)$/i.exec(one.name), one]).filter(([m]) => m).sort((a, b) => a[0][1] - b[0][1])
        .map(([, one]) => ({ one, text: noPassword(h.str(one)) })).filter((row) => row.text);
      for (const { one, text } of rows) {
        const d = h.raw(when, one.name), t = d && d.length >= 8 ? fileTime(d, 0) : 0;
        if (t) x.event({ t, kind: "typed", what: "Typed into Internet Explorer's address bar", who: x.who, path: /^(?:[a-z]:\\|\\\\)/i.test(text) ? text : "", detail: text, from: x.from(k, one.name) });
      }
      if (rows.length) x.out.lists.push({ title: "Typed into the address bar", who: x.who, from: x.from(k), t: k.t, rows: rows.slice(0, MOST.rows).map((row) => row.text) });
    }

    // Files chosen in the Open and Save As boxes: a key for each ending, and "*" for every file whatever its ending.
    // Each value is a list of shell items. LastVisitedPidlMRU has the program's name first, then the folder it used.
    function dialogs(x) {
      const h = x.h, base = "Software\\" + EXPLORER + "ComDlg32\\", files = new Set(), told = new Set(), all = h.key(base + "OpenSavePidlMRU"), last = h.key(base + "LastVisitedPidlMRU"), rows = [];
      const star = (k) => (k.name === "*" ? 1 : 0);
      let newest = 0;
      x.nameless = 0;
      for (const k of h.subkeys(all, MOST.keys).sort((a, b) => star(b) - star(a) || b.t - a.t)) {
        const v = h.values(k), { names, first } = newestFirst(h, v);
        newest = Math.max(newest, k.t);
        names.slice(0, MOST.entries).forEach((name, i) => {
          const d = h.raw(v, name), path = d ? placeOf(d, 0, x) : "";
          if (!path) return;
          if (files.size < MOST.rows) files.add(path);
          // The same file is in "*" and under its own ending, written at the same moment: that is one event.
          if (i || !first || told.has(k.t + path)) return;
          told.add(k.t + path);
          x.event({ t: k.t, kind: "opened", what: "Opened or saved through a file dialog", who: x.who, path,
            detail: `The newest ${star(k) ? "file of any kind" : `.${k.name} file`} chosen in an Open or Save As box. The time is when that list last changed`, from: x.from(k, name) });
        });
      }
      if (files.size) x.out.lists.push({ title: "Opened or saved through a file dialog", who: x.who, from: x.from(all), t: newest, rows: [...files] });
      const v = h.values(last);
      for (const name of newestFirst(h, v).names.slice(0, MOST.rows)) {
        const d = h.raw(v, name);
        let end = 0;
        while (d && end + 1 < d.length && (d[end] || d[end + 1])) end += 2;
        const program = d ? clean(wide(d, 0, end)) : "", path = d ? placeOf(d, end + 2, x) : "";
        if (program && path) rows.push({ text: path, note: program });
      }
      if (rows.length) x.out.lists.push({ title: "Folders last used by each program's file dialog", who: x.who, from: x.from(last), t: last.t, rows });
      if (x.nameless) x.note(`${thousands(x.nameless)} steps in the paths chosen through file dialogs could not be named.`);
    }

    // PuTTY's and WinSCP's saved sessions: where each goes and as whom. A saved password is never opened.
    const REMOTE = [["PuTTY session saved", "SimonTatham\\PuTTY\\Sessions"], ["WinSCP session saved", "Martin Prikryl\\WinSCP 2\\Sessions"]];
    function remotes(x) {
      const h = x.h;
      for (const [what, place] of REMOTE) for (const k of h.subkeys(h.key("Software\\" + place), MOST.entries)) {
        const v = h.values(k), host = noPassword(h.text(v, "HostName")), user = h.text(v, "UserName"), port = h.int(v, "PortNumber"), how = h.text(v, "Protocol");
        if (host) x.event({ t: k.t, kind: "remote-out", what, who: x.who, host, from: x.from(k),
          detail: `To ${host}${user ? " as " + user : ""}${port ? ", port " + port : ""}${how ? ", by " + how : ""}. The time is when the session was last changed, which need not be when it was used` });
      }
    }

    // Office keeps its recent documents as "[F00000000][T01DCB2764D5A1E00][O00000000]*C:\a\b.docx": T is a FILETIME.
    function office(x) {
      const h = x.h;
      for (const version of h.subkeys(h.key("Software\\Microsoft\\Office"), 100)) {
        if (!/^\d+\.\d+$/.test(version.name)) continue;
        for (const app of h.subkeys(version, 100)) {
          const places = [h.child(app, "File MRU")].concat(h.subkeys(h.child(app, "User MRU"), 50).map((id) => h.child(id, "File MRU")));
          for (const k of places) for (const v of h.values(k).values()) {
            const m = /^item \d+$/i.test(v.name) ? /\[T([0-9A-F]{8})([0-9A-F]{8})\][^*]*\*(.+)$/i.exec(h.str(v)) : null;
            const t = m ? Math.floor((parseInt(m[1], 16) * 4294967296 + parseInt(m[2], 16)) / 1e7) - 11644473600 : 0;
            if (m) x.event({ t, kind: "opened", what: "Opened in " + app.name, who: x.who, path: m[3], detail: `The time ${app.name} keeps with it in its list of recent documents`, from: x.from(k, v.name) });
          }
        }
      }
    }

    // ---- SAM, UsrClass.dat and Amcache.hve
    // A local account is a key under Names, whose one value has the account's number (RID) as its type, and a
    // key named by that number in hex. Its F value has the times and counts. V has the password hashes among
    // other things, and is never opened. The machine's own SID ends the Account key's V, which has no hashes.
    function accounts(x) {
      const h = x.h, account = h.key("SAM\\Domains\\Account"), users = h.child(account, "Users"), tail = h.raw(h.values(account), "V");
      const at = tail ? tail.length - 24 : -1, machine = at >= 0 && u32(tail, at) === 0x401 && u32(tail, at + 4) === 0x5000000 && u32(tail, at + 8) === 21
        ? `S-1-5-21-${u32(tail, at + 12)}-${u32(tail, at + 16)}-${u32(tail, at + 20)}` : "";
      for (const k of x.some(h.child(users, "Names"), MOST.keys, "local accounts")) {
        const own = h.values(k).get("");
        if (!own) continue;
        const rid = own.type, record = h.child(users, rid.toString(16).toUpperCase().padStart(8, "0")), f = h.raw(h.values(record), "F");
        const has = f && f.length >= 68, signedIn = has ? fileTime(f, 8) : 0, set = has ? fileTime(f, 24) : 0, failed = has ? fileTime(f, 40) : 0, times = has ? u16(f, 66) : 0;
        const off = has && (u16(f, 56) & 1), from = record ? x.from(record, "F") : x.from(k);
        x.out.accounts.push({ sid: machine ? machine + "-" + rid : "", rid, name: k.name, folder: "" });
        x.fact("Local account", `${k.name} (number ${rid})${off ? ", turned off" : ""}: ` + [k.t ? "made " + stamp(k.t) : "", signedIn ? "last signed in " + stamp(signedIn) : has ? "never signed in" : "",
          set ? "password last set " + stamp(set) : "", has ? thousands(times) + (times === 1 ? " sign-in" : " sign-ins") : ""].filter(Boolean).join(", "), from);
        x.event({ t: k.t, kind: "account", what: "Local account made", who: k.name, detail: `Account number ${rid}. The time is when the key with its name last changed`, from: x.from(k) });
        x.event({ t: signedIn, kind: "account", what: "Local account last signed in", who: k.name, detail: thousands(times) + (times === 1 ? " sign-in" : " sign-ins") + " counted", from });
        x.event({ t: set, kind: "account", what: "Local account's password last set", who: k.name, from });
        x.event({ t: failed, kind: "account", what: "Local account's last failed sign-in", who: k.name, from });
      }
    }

    // MuiCache keeps the display name of programs an account has started, as "<path>.FriendlyAppName". No times.
    function muiCache(x) {
      const h = x.h, k = h.key("Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"), found = new Map();
      for (const v of h.values(k).values()) {
        const m = /^([^@].*)\.(FriendlyAppName|ApplicationCompany)$/.exec(v.name), said = m && found.size < MOST.programs ? h.str(v) : "";
        if (said) (found.get(m[1]) || found.set(m[1], []).get(m[1])).push({ label: m[2] === "FriendlyAppName" ? "Name" : "Company", value: said });
      }
      for (const [path, said] of found) x.program({ path, by: "muicache", who: x.who, facts: said, from: x.from(k) });
    }

    // Amcache lists program files Windows has seen, each with a SHA-1 of the file (of its first 31,457,280
    // bytes when it is larger). A file being listed shows it was there, not that it ran. Newer versions of Windows
    // keep no folder: often there is only the SHA-1, and a name in the entry's own name, "tool.exe|<16 hex digits>",
    // which is cut short after 16 characters. The file is then given by that name alone.
    const WHOLE = /\.(?:exe|dll|sys|com|scr|cpl|ocx|msi|bat|cmd|drv|efi)$/i;
    function amcacheFiles(x) {
      const h = x.h, top = h.key("Root\\InventoryApplicationFile");
      if (!top && h.key("Root\\File")) x.note("This Amcache is in the older layout (Root\\File), which is not read.");
      let bare = 0, cuts = 0;
      for (const k of x.some(top, MOST.programs, "program files")) {
        const v = h.values(k), long = h.text(v, "LowerCaseLongPath"), own = h.text(v, "Name"), key = (/^(.+)\|[0-9a-f]{1,16}$/i.exec(k.name) || [])[1] || "", path = long || own || key, id = h.text(v, "FileId"), size = h.int(v, "Size") ?? (parseInt(h.text(v, "Size")) || null);
        if (!path) continue;
        const cut = !long && !own && key.length === 16 && !WHOLE.test(key);
        if (!long) bare++;
        if (cut) cuts++;
        const built = h.text(v, "LinkDate"), t = usDate(built), said = [];
        if (/^0000[0-9a-f]{40}$/i.test(id)) said.push({ label: size > 31457280 ? "SHA-1 of its first 30 MB" : "SHA-1", value: id.slice(4).toLowerCase() });
        if (size !== null) said.push({ label: "Size", value: thousands(size) + " bytes" });
        for (const [label, value] of [["Publisher", "Publisher"], ["Product", "ProductName"], ["Version", "Version"]]) if (h.text(v, value)) said.push({ label, value: h.text(v, value) });
        if (built) said.push({ label: "Built, by its own account", value: t ? stamp(t) : built });
        if (cut) said.push({ label: "Name", value: "Cut short by Windows after 16 characters" });
        x.program({ path, by: "amcache", first: k.t, facts: said, from: x.from(k) });
      }
      if (bare) x.note(`Amcache gives no folder for ${many(bare, "program file")}, because this version of Windows does not record it${cuts ? `, and ${thousands(cuts)} of the names ${cuts === 1 ? "is" : "are"} cut short after 16 characters` : ""}.`);
    }
    function amcacheApps(x) {
      const h = x.h;
      for (const k of x.some(h.key("Root\\InventoryApplication"), MOST.keys, "installed programs")) {
        const v = h.values(k), name = h.text(v, "Name"), version = h.text(v, "Version"), maker = h.text(v, "Publisher"), source = h.text(v, "Source"), day = usDate(h.text(v, "InstallDate"));
        if (!name) continue;
        const said = [name + (version && !name.includes(version) ? " " + version : ""), maker && "by " + maker, source && "found as " + source].filter(Boolean).join(", ");
        x.event({ t: day || k.t, kind: "installed", what: day ? "Program installed" : "Program listed as installed", path: h.text(v, "RootDirPath"),
          detail: said + (day ? ". The time is the install date Windows worked out, taken as UTC" : ". No install date was kept, so the time is when Windows listed it"), from: x.from(k) });
      }
    }

    // ---- which hive it is, told from the keys it has, and what to read from it
    // The order matters. SYSTEM has a Software key and a Keyboard Layout key of its own, a real account's hive can have
    // a stray Microsoft\Windows\CurrentVersion beside its Software key, as SOFTWARE does, and a real UsrClass.dat can
    // have a stray Software\Microsoft, as an account's hive does.
    const has = (...paths) => (h) => paths.some((path) => h.key(path));
    const account = (h) => h.key("Software\\Microsoft") && ["Control Panel", "Environment", "AppEvents", "Console", "Keyboard Layout"].some((name) => h.key(name));
    const HIVES = [
      { id: "SYSTEM", is: has("ControlSet001\\Control", "ControlSet001\\Services", "ControlSet002\\Control", "Select"), read: [controlSet, facts, zone, services, usb, bam, shimCache] },
      { id: "SAM", is: has("SAM\\Domains\\Account"), read: [accounts] },
      { id: "SECURITY", is: has("Policy\\PolAdtEv", "Policy\\Secrets") },
      { id: "Amcache.hve", is: has("Root\\InventoryApplicationFile", "Root\\InventoryApplication", "Root\\File", "Root\\Programs"), read: [amcacheFiles, amcacheApps] },
      { id: "SOFTWARE", is: (h) => h.key(CURRENT + "\\ProfileList") || (!account(h) && has(CURRENT, "Microsoft\\Windows\\CurrentVersion")(h)), soft: "",
        read: [facts, profiles, autostarts, winlogon, debuggers, installed, defender, networks] },
      { id: "UsrClass.dat", is: (h) => h.key("Local Settings") && !account(h), user: true, read: [muiCache, bags] },
      { id: "NTUSER.DAT", is: (h) => account(h) || has("Software\\Microsoft", "Software\\Classes")(h), soft: "Software\\", user: true, read: [autostarts, winlogon, installed, userAssist, rdpOut, shares, lists, office, typed, dialogs, remotes, bags] },
      { id: "BCD", is: (h) => h.key("Objects") && h.key("Description") },
    ];

    function read(bytes, where) {
      const file = where || {}, { bytes: whole, said: replayed } = replay(bytes, file.logs), h = parse(whole);
      if (!h) return null;
      if (h.log) return { what: "Registry transaction log (changes waiting to go into its hive; not read)", records: 0 };
      if (!h.root) throw new Error("This registry hive is damaged: its first key could not be read.");
      const hive = HIVES.find((one) => one.is(h)), records = h.count();
      if (!hive || !hive.read) return { what: hive ? hive.id + " registry hive" : "Registry hive", records };
      // The system's own account has a hive like any other account's, named DEFAULT.
      const called = hive.id === "NTUSER.DAT" && /^default$/i.test(file.name || "") ? "DEFAULT" : hive.id;
      const out = { what: called + " registry hive", records, notes: [], machine: [], accounts: [], events: [], programs: [], lists: [] };
      const text = (s) => typeof s === "string" ? s : "";
      const x = { h, hive: hive.id, soft: hive.soft || "", who: hive.user ? text(file.user) : "", ccs: "", out,
        note: (said) => { if (out.notes.length < 50 && !out.notes.includes(said)) out.notes.push(said); },
        from: (k, value) => called + ", " + k.path + (value ? ", " + value : ""),
        // A key's subkeys, no more than a limit of them, with a note when the hive has more.
        some: (k, most, things) => {
          const all = h.subkeys(k, most + 1);
          if (all.length > most) x.note(`Only the first ${thousands(most)} ${things} were read: the hive has more.`);
          return all.slice(0, most);
        },
        fact: (label, value, from) => { if (out.machine.length < MOST.keys) out.machine.push({ label, value, from }); },
        // An event needs a time: a key whose time cannot be believed gives none.
        event: (e) => {
          if (!sane(e.t)) return 0;
          const { t, kind, what, who, path, command, detail, from, ...more } = e, made = { t, kind, what, who: text(who), path: text(path), detail: text(detail), from, ...more };
          if (command && command !== made.path) made.command = command;
          return out.events.push(made) && 1;
        },
        program: (p) => out.programs.push({ path: p.path, by: p.by, who: text(p.who), first: p.first || 0, last: p.last || 0, count: p.count || 0, facts: p.facts || [], from: p.from, ...(p.modified ? { modified: p.modified } : {}) }) && 1 };
      if (replayed) x.note(replayed);
      if (h.short) x.note("The file is shorter than the hive says it is, so what was in the missing part could not be read.");
      for (const part of hive.read) {
        try { part(x); } catch (e) { if (e instanceof RangeError) throw e; x.note("Part of this hive could not be read, and was left out."); }
      }
      if (h.tired()) x.note("Reading stopped early: the hive is damaged, or far larger than a hive should be.");
      if (out.events.length > MOST.events) {
        out.events.sort((a, b) => b.t - a.t);
        x.note(`${thousands(out.events.length - MOST.events)} older events were left out: only the newest ${thousands(MOST.events)} are kept.`);
        out.events.length = MOST.events;
      }
      for (const part of ["notes", "machine", "accounts", "events", "programs", "lists"]) if (!out[part].length) delete out[part];
      return out;
    }

    // ---- one hive, opened to walk through and search
    // Never shown, whatever hive it is in: a value named for a password, key or token, and what is in the places below.
    const NAMED = /pass[\s_-]?w(?:or)?d|pwd|secret|token|(?:api|private)[\s_-]?key/i;
    // Names that often go with something secret and often with a plain setting. A setting that is a number is shown, and
    // so is a value named by a path, as in the lists of programs that ran.
    const PERHAPS = /pass[\s_-]?(?:phrase|code)|credential|(?:licen[cs]e|product|access|encryption|session|master|shared|recovery)[\s_-]?key|digitalproductid/i;
    const PLACES_HIDDEN = [/(?:^|\\)(?:passwords?|secrets?|tokens?|(?:api|private) ?keys?)(?:\\|$)/i, /\\IntelliForms\\(?:Storage\d*|SPW)(?:\\|$)/i, /\\Protected Storage System Provider(?:\\|$)/i,
      /\\BTHPORT\\Parameters\\Keys(?:\\|$)/i, /\\WZCSVC\\/i, /(?:^|\\)Policy\\(?:Secrets|PolEKList|PolSecretEncryptionKey)(?:\\|$)/i];
    const SPEECH = /\\Speech(?:_OneCore)?\\/i; // where a "token" is a voice
    const HIDDEN = "(hidden)", isNumber = (type) => type === DWORD || type === DWORD_BE || type === QWORD;
    // Of an account in SAM only the names are shown: its values hold the password hashes and the key to them.
    const secret = (hive, path, v) => NAMED.test(v.name) || (!isNumber(v.type) && ((PERHAPS.test(v.name) && !v.name.includes("\\")) || (!SPEECH.test(path) && PLACES_HIDDEN.some((one) => one.test(path)))))
      || ((hive === "SAM" || /(?:^|\\)SAM\\Domains\\/i.test(path)) && v.size > 0 && (!isNumber(v.type) || /(?:^|\\)Users\\[0-9a-f]{8}(?:\\|$)/i.test(path)));
    // SNMP's passwords are the names of the values in this key, so there the name is what is hidden.
    const nameless = (path) => /\\SNMP\\Parameters\\ValidCommunities$/i.test(path);
    // A password inside a longer text, as in a web address or a command line, is taken out and the rest is shown.
    // Every repeat that could start anywhere has a limit, so a long text without a match is still read once.
    const IN_TEXT = [[/([a-z][a-z0-9+.-]{0,20}:\/\/[^\s/?#:@"]*):[^\s/?#"]*@/gi, "$1@"],
      [/((?:^|[\s"'])(?:--?|\/)(?:pass(?:word|wd|phrase)?|pwd?|token|secret|api-?key|client-?secret)(?:\s+|[=:]\s*))(?:"[^"]*"|'[^']*'|[^\s"']+)/gi, "$1" + HIDDEN],
      // A PublicKeyToken is part of the name of a .NET file and no secret.
      [/((?:publickey)?(?:passw(?:or)?d|pwd|secret|token|api[_-]?key)\s*[=:]\s*)(?!\(hidden\))(?:"[^"]*"|'[^']*'|[^\s;&,"']+)/gi, (all, name) => /^publickey/i.test(name) ? all : name + HIDDEN],
      [/(\s[-/]u\s+(?:"[^"]*"|\S+)\s+[-/]p\s+)(?:"[^"]*"|\S+)/gi, "$1" + HIDDEN], [/(\s[-/]p\s+)(?:"[^"]*"|\S+)(?=\s+[-/]u\s)/gi, "$1" + HIDDEN],
      [/(\bnet1?(?:\.exe)?"?\s+user\s+(?:"[^"]*"|[^\s/]\S*)\s+)(?:"[^"]*"|[^\s/]\S*)/gi, "$1" + HIDDEN],
      [/(\bnet1?(?:\.exe)?"?\s+use\s[^\n]{0,300}?\/user:(?:"[^"]*"|\S+)\s+)(?:"[^"]*"|[^\s/]\S*)/gi, "$1" + HIDDEN],
      [/(\bnet1?(?:\.exe)?"?\s+use\s+(?:[a-z*]:?\s+)?\\\\(?:"[^"]*"|\S+)\s+)(?:"[^"]*"|[^\s/]\S*)(?=[^\n]{0,300}?\/user:)/gi, "$1" + HIDDEN]];
    const scrub = (text) => IN_TEXT.reduce((said, [find, say]) => said.replace(find, say), text);
    const visible = (text) => text.replace(/[\x00-\x1f\x7f]/g, (c) => c === "\x7f" ? "\u2421" : String.fromCharCode(0x2400 + c.charCodeAt(0))); // a name can start with a zero, to keep out of sight
    const shorten = (text, most) => text.length > most ? text.slice(0, most - 1) + "\u2026" : text;
    const TYPE_NAMES = ["REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"];
    const typeName = (type) => TYPE_NAMES[type] || "0x" + type.toString(16).padStart(8, "0");
    const hexOf = (d, from, to) => { let s = ""; for (let i = from; i < to; i++) s += (i > from ? " " : "") + (d[i] < 16 ? "0" : "") + d[i].toString(16); return s; };
    function dump(d) {
      const lines = [], end = Math.min(d.length, MOST.whole);
      for (let o = 0; o < end; o += 16) {
        const to = Math.min(end, o + 16);
        let text = "";
        for (let i = o; i < to; i++) text += d[i] > 31 && d[i] < 127 ? String.fromCharCode(d[i]) : ".";
        lines.push(o.toString(16).padStart(4, "0") + "  " + hexOf(d, o, to).padEnd(47) + "  " + text);
      }
      return lines.join("\n") + (end < d.length ? `\n\u2026 and ${thousands(d.length - end)} more bytes` : "");
    }
    // The text some bytes start with, up to its closing zero, or "" when they are not text. Any two bytes make some letter,
    // so half of them at least must be Latin, Greek, Cyrillic, Hebrew or Arabic.
    function startsWith(d) {
      let end = 0, near = 0;
      while (end + 1 < d.length && end < 1040 && (d[end] || d[end + 1])) { const page = d[end + 1]; if (!page || (page > 2 && page < 7)) near++; end += 2; }
      if (end < 6 || end >= 1040 || near * 4 < end) return "";
      const text = wide(d, 0, end);
      return /^[\p{L}\p{N}\p{P}\p{S}\p{M}\p{Zs}]+$/u.test(text) ? text : "";
    }
    // Where a list of shell items leads, for the keys File Explorer keeps them in: { place, secret }.
    const ITEMS = /\\(?:(BagMRU)(?:\\[\d\\]+)?|ComDlg32\\(?:OpenSavePidlMRU(?:\\[^\\]+)?|(LastVisitedPidlMRU(?:Legacy)?)))$/i;
    function placeIn(path, v, d) {
      const kind = /^\d+$/.test(v.name) ? ITEMS.exec(path) : null;
      if (!kind) return null;
      let from = 0, first = "";
      if (kind[2]) { first = startsWith(d); from = first.length * 2 + 2; }
      for (let o = from, i = 0; i < MOST.deep && o + 3 <= d.length && u16(d, o) >= 3; i++, o += u16(d, o)) if (d[o + 2] === 0x61) return { place: "", secret: true }; // an FTP site, whose password is among its bytes
      const place = placeOf(d, from, { nameless: 0 });
      return { place: place && first ? place + ", by " + first : place, secret: false };
    }

    // One value in words: { name, type, short, more }. `short` is for the list, and `more` for when it is opened.
    function valueOf(h, hive, path, v) {
      const assist = v.type === BINARY && /(?:^|\\)UserAssist\\[^\\]+\\Count$/i.test(path), more = [], add = (label, value) => { if (value) more.push({ label, value: String(value) }); };
      const name = nameless(path) ? HIDDEN : v.name ? scrub(visible(assist ? readable(v.name) : v.name)) : "(default)", type = typeName(v.type);
      let size = "";
      const say = (short, whole) => { more.unshift({ label: "Value", value: whole }); add("Size", size); return { name, type, short: shorten(short, MOST.cell), more }; };
      if (assist && v.name) add("Name as written in the hive", visible(v.name));
      if (hive === "SAM" && !v.size && v.type > 11) add("Account number", v.type); // under Names, the type is the number of the account
      if (secret(hive, path, v)) return say(HIDDEN, HIDDEN);
      const d = h.data(v);
      if (!d) return say("(could not be read)", "The hive says this value has " + thousands(v.size) + " bytes, but they are not there.");
      size = many(v.size, "byte");
      if (!d.length) return say("(empty)", "(empty)");
      if (v.type === SZ || v.type === EXPAND_SZ || v.type === MULTI_SZ || v.type === LINK) {
        const all = wide(d, 0, d.length), parts = v.type === MULTI_SZ ? all.split("\0").filter(Boolean) : [v.type === LINK ? all : upTo(all)];
        const text = parts.map((part) => scrub(visible(part.slice(0, MOST.whole * 2))));
        const whole = text.join("\n"), long = parts.reduce((n, part) => n + part.length, 0), rest = v.type === SZ || v.type === EXPAND_SZ ? all.slice(parts[0].length).replace(/\0/g, "") : "";
        if (rest.length > 1) add("After the end of the text", shorten(scrub(visible(rest.slice(0, MOST.whole))), MOST.cell)); // Windows' own tools stop at the first zero
        if (!whole) return say("(empty)", "(empty)");
        return say(text.join("; "), whole.length > MOST.whole ? whole.slice(0, MOST.whole) + `\n\u2026 of ${thousands(long)} letters in all` : whole);
      }
      if ((v.type === DWORD || v.type === DWORD_BE) && d.length === 4) {
        const n = h.num(v), said = `${n} (0x${n.toString(16).padStart(8, "0")})`;
        if (n > 0x7fffffff) add("With a sign", n - 4294967296);
        if (/(?:date|time)$/i.test(v.name) && n > 946684800 && sane(n)) add("As a date", stamp(n));
        return say(said, said);
      }
      const t = d.length === 8 ? fileTime(d, 0) : 0;
      if (v.type === QWORD && d.length === 8) {
        const said = `${(BigInt(u32(d, 4)) << 32n) | BigInt(u32(d, 0))} (0x${u32(d, 4).toString(16).padStart(8, "0")}${u32(d, 0).toString(16).padStart(8, "0")})`;
        if (t) add("As a date", stamp(t));
        return say(t ? `${stamp(t)}, ${said}` : said, said);
      }
      // Bytes. What they mean comes first where that is known, and then the bytes.
      const items = placeIn(path, v, d), raw = String.fromCharCode.apply(null, d.subarray(0, MOST.whole)).replace(/\0/g, "");
      if ((items && items.secret) || scrub(raw) !== raw) return say(HIDDEN, HIDDEN);
      let means = "";
      if (t) add("As a date", means = stamp(t));
      else if (items && items.place) add("Leads to", means = visible(items.place));
      else if (assist && d.length >= 72) {
        const last = fileTime(d, 60), front = u32(d, 12);
        add("Times run", u32(d, 4) || "0");
        add("Last run", last ? stamp(last) : "");
        add("Time in front", front ? span(front) : "");
        means = "run " + u32(d, 4) + (u32(d, 4) === 1 ? " time" : " times") + (last ? ", last " + stamp(last) : "");
      } else if (/\\bam\\(?:State\\)?UserSettings\\/i.test(path) && d.length >= 8 && fileTime(d, 0)) add("Last run", means = stamp(fileTime(d, 0)));
      else { const text = startsWith(d); if (text) add("Starts with the text", means = scrub(visible(text))); }
      const bytes = hexOf(d, 0, Math.min(16, d.length)) + (d.length > 16 ? " \u2026" : "");
      return say(means ? `${shorten(means, MOST.cell - 60)} (${bytes})` : bytes, dump(d));
    }

    // Where to start in each hive, and what each place answers. CCS is the control set the machine last ran with.
    const EACH = [[RUN + "Run", "Run keys", "What starts at every sign-in"], [RUN + "RunOnce", "RunOnce key", "What starts once, at the next sign-in"]];
    const GOOD = {
      SYSTEM: [["CCS\\Services", "Services", "Which services and drivers are set up, and the program each one runs"],
        ["CCS\\Enum\\USBSTOR", "USBSTOR", "Which USB drives were plugged in, each with its serial number"],
        ["MountedDevices", "MountedDevices", "Which disk or USB drive had each drive letter"],
        ["CCS\\Services\\bam\\State\\UserSettings", "BAM", "When each account last ran each program"],
        ["CCS\\Control\\Terminal Server", "Remote Desktop", "Whether Remote Desktop is let in: fDenyTSConnections is 0 when it is"],
        ["CCS\\Services\\Tcpip\\Parameters\\Interfaces", "Network addresses", "Which IP addresses the machine had"],
        ["CCS\\Services\\LanmanServer\\Shares", "Shared folders", "Which folders others could open over the network"],
        ["CCS\\Services\\SharedAccess\\Parameters\\FirewallPolicy", "Firewall", "Whether the firewall was on, and its rules"],
        ["CCS\\Control\\ComputerName\\ComputerName", "Computer name", "What the machine is called"], ["CCS\\Control\\TimeZoneInformation", "Time zone", "Which time zone its clock showed"]],
      SOFTWARE: [...EACH, ["WOW6432Node\\" + RUN + "Run", "Run keys, 32-bit", "What starts at every sign-in, for 32-bit programs"],
        [RUN + "Uninstall", "Installed programs", "Which programs were installed, by whom they were made and when"], [CURRENT + "\\NetworkList\\Profiles", "NetworkList", "Which networks the machine joined, with the first and last time"],
        [CURRENT + "\\ProfileList", "Accounts", "Which accounts have a folder on the machine"], [CURRENT + "\\Winlogon", "Winlogon", "What starts at sign-in: Shell and Userinit"],
        [CURRENT + "\\Image File Execution Options", "Image File Execution Options", "Whether a program is set to start in place of another"], [CURRENT + "\\Schedule\\TaskCache\\Tree", "Scheduled tasks", "Which scheduled tasks are set up"],
        ["Microsoft\\Windows Defender\\Exclusions", "Defender exclusions", "What virus scans were told to leave out"], ["Microsoft\\Windows Portable Devices\\Devices", "Portable devices", "What phones, cameras and USB drives were called"],
        [CURRENT, "Windows version", "Which Windows this is and when it was installed"]],
      "NTUSER.DAT": [...EACH, [EXPLORER + "UserAssist", "UserAssist", "Which programs the account started, how often and when last"], [EXPLORER + "RecentDocs", "RecentDocs", "Which files and folders were opened lately"],
        [EXPLORER + "RunMRU", "RunMRU", "What was typed into the Run box"], [EXPLORER + "TypedPaths", "TypedPaths", "What was typed into File Explorer's address bar"], [EXPLORER + "WordWheelQuery", "WordWheelQuery", "What was searched for in File Explorer"],
        [EXPLORER + "ComDlg32\\OpenSavePidlMRU", "Open and Save boxes", "Which files were chosen in an Open or Save As box"], ["Microsoft\\Terminal Server Client", "Terminal Server Client", "Which computers were connected to by Remote Desktop"],
        [EXPLORER + "MountPoints2", "MountPoints2", "Which drives and network shares were used"], ["Microsoft\\Internet Explorer\\TypedURLs", "TypedURLs", "What was typed into Internet Explorer's address bar"],
        ["SimonTatham\\PuTTY", "PuTTY", "Which servers PuTTY connected to"], ["Martin Prikryl\\WinSCP 2\\Sessions", "WinSCP", "Which servers files were copied to or from with WinSCP"], ["Microsoft\\Office", "Office", "Which documents were opened in Office, under File MRU"]]
        .map(([place, ...rest]) => ["Software\\" + place, ...rest]),
      "UsrClass.dat": [["Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", "BagMRU", "Which folders were opened in File Explorer"], ["Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache", "MuiCache", "Which programs the account has started"]],
      "Amcache.hve": [["Root\\InventoryApplicationFile", "InventoryApplicationFile", "Which program files were on the machine, each with its SHA-1"], ["Root\\InventoryApplication", "InventoryApplication", "Which programs were installed"],
        ["Root\\InventoryDriverBinary", "InventoryDriverBinary", "Which drivers were on the machine"], ["Root\\InventoryDevicePnp", "InventoryDevicePnp", "Which devices were connected"], ["Root\\File", "File", "Which program files were on the machine, in the older layout"]],
      SAM: [["SAM\\Domains\\Account\\Users\\Names", "Local accounts", "Which accounts are on the machine itself"], ["SAM\\Domains\\Builtin\\Aliases\\Names", "Local groups", "Which groups are on the machine, such as Administrators"]],
    };
    const ABOUT = ["displayname", "profilename", "profileimagepath", "friendlyname", "lowercaselongpath", "imagepath", "debugger", "hostname", "drivername", "driverdesc"];
    const SEARCHED = [["key", "Name of a key"], ["name", "Name of a value"], ["text", "Text of a value"]];
    const COLUMNS = [{ id: "name", label: "Name", type: "text" }, { id: "type", label: "Type", type: "text" }, { id: "value", label: "Value", type: "text" }];
    const FOUND = [{ id: "in", label: "Found in", type: "text" }, { id: "key", label: "Key", type: "code" }, { id: "name", label: "Name", type: "text" }, { id: "value", label: "Value", type: "text" }, { id: "t", label: "Key last changed", type: "time" }];
    const many = (n, one) => thousands(n) + " " + one + (n === 1 ? "" : "s");
    const holds = (k) => k.subkeys || k.count ? [k.subkeys ? many(k.subkeys, "key") : "", k.count ? many(k.count, "value") : ""].filter(Boolean).join(", ") : "nothing in it";

    function look(bytes, where) {
      const file = where || {}, { bytes: whole, said: replayed } = replay(bytes, file.logs), h = parse(whole), called = typeof file.name === "string" ? file.name : "";
      if (!h) return null;
      if (h.log) return { view: () => ({ title: "Registry transaction log", notes: ["This file holds changes waiting to go into the hive beside it, which has the same name without .LOG. Open that one: the changes are put back first."] }) };
      if (!h.root) throw new Error("This registry hive is damaged: its first key could not be read.");
      // Nothing of the SECURITY hive is ever shown, so it is told by its file name and by any key only it has.
      const policy = h.subkeys(h.root, 1000).find((k) => /^policy$/i.test(k.name));
      if (/^security(?:\.|$)/i.test(called) || h.subkeys(policy, 1000).some((k) => /^(?:PolAdtEv|Secrets|PolEKList|PolSecretEncryptionKey|PolRevision|Accounts|PolAcDms\w|PolPrDms\w|DefQuota)$/i.test(k.name)))
        return { view: () => ({ title: "SECURITY registry hive", notes: ["This hive holds saved passwords and the keys to them, so nothing in it is shown."] }) };
      const known = HIVES.find((one) => one.is(h)) || { id: "" }, hive = /^sam(?:\.|$)/i.test(called) ? "SAM" : known.id;
      const label = hive === "NTUSER.DAT" && /^default$/i.test(called) ? "DEFAULT" : hive || called || "Registry", ccs = hive === "SYSTEM" ? currentSet(h) : "";
      const title = label + (/ hive$/i.test(label) ? "" : " registry hive") + (known.user && file.user ? ", " + file.user : "");
      let total = -1, last = null;

      // The keys from the top to one, each { off, up, name, k }. As many of them as there are, when a path leads nowhere.
      function stepsTo(path) {
        const steps = [{ off: h.root.off, name: "", k: h.root }];
        for (const part of path.split("\\").filter(Boolean)) {
          // A damaged list can have the wrong hash beside a name, so a key that is not found by it is looked for by name.
          const up = steps[steps.length - 1], k = h.child(up.k, part) || h.subkeys(up.k).find((one) => one.name.toLowerCase() === part.toLowerCase());
          if (!k) return { steps, lost: true };
          steps.push({ off: k.off, up, name: k.name, k });
        }
        return { steps, lost: false };
      }
      const pathOf = (step) => { const names = []; for (let one = step; one.up; one = one.up) { if (one.name === undefined) one.name = (h.at(one.off, "") || { name: "" }).name; names.unshift(one.name); } return names.join("\\"); };
      const whereIs = (path, name) => [label, path && visible(path), name].filter(Boolean).join(", ");
      // A key named by a number often says what it is about in one of its values.
      const about = (k) => {
        const values = k.count && k.count < 200 ? h.values(k) : null;
        for (const name of values ? ABOUT : []) {
          const v = values.get(name), said = v && (v.type === SZ || v.type === EXPAND_SZ) && v.size > 2 && !secret(hive, k.path, v) ? valueOf(h, hive, k.path, v).short : "";
          if (said && said[0] !== "@" && said !== k.name) return ": " + shorten(said, 120);
        }
        return "";
      };
      const branch = (k) => ({ at: k.path, name: visible(k.name) || "(no name)", note: holds(k) + about(k), t: k.t });

      // The matches of a search are kept until another is asked for, so sorting and paging do not search again.
      function search(q, steps) {
        const from = steps[steps.length - 1], path = from.k.path, asked = path + "\0" + q;
        if (last && last.asked === asked) return last;
        // A path copied from Registry Editor starts with where Windows shows the hive, and has CurrentControlSet.
        const bare = q.replace(/^(?:Computer\\)?(?:HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER|HKU|HKEY_USERS)\\/i, "");
        const inside = bare !== q ? bare.replace(hive === "NTUSER.DAT" ? /^S-1-5-[\d-]+\\/i : new RegExp("^" + label.replace(/[^\w]/g, "\\$&") + "\\\\", "i"), "") : q;
        const text = ccs ? inside.replace(/^(?:SYSTEM\\)?CurrentControlSet(?=\\|$)/i, ccs) : inside, small = text.toLowerCase();
        const until = Date.now() + MOST.seconds * 1000;
        const found = h.hunt(from, text, until, (hit) => {
          if (!hit.off) return true;
          const path = pathOf(hit.step), v = h.value(hit.off);
          if (!v || (hit.name && nameless(path))) return false;
          if (hit.name) return true;
          // What is hidden must not be found either: a match would give it away.
          if (secret(hive, path, v)) return false;
          const said = valueOf(h, hive, path, v);
          if (said.short === HIDDEN) return false;
          const d = h.data(v), all = !d ? "" : v.type === SZ || v.type === EXPAND_SZ || v.type === MULTI_SZ || v.type === LINK ? wide(d, 0, d.length) : startsWith(d), found = all.toLowerCase().indexOf(small);
          return found >= 0 && scrub(all.slice(Math.max(0, found - 2000), found + small.length + 2000)).toLowerCase().includes(small);
        });
        return (last = { asked, ...found });
      }

      function view(ask) {
        const want = ask || {}, text = (s) => typeof s === "string" ? s : "", q = text(want.q).trim(), notes = [], whole = (n, usual, most) => Number.isFinite(n) && n >= 0 ? Math.min(Math.floor(n), most) : usual;
        const offset = whole(want.offset, 0, 1e9), limit = whole(want.limit, 200, MOST.page), chosen = (id) => { const list = want.filters && want.filters[id]; return Array.isArray(list) && list.length ? new Set(list.map(String)) : null; };
        h.fresh();
        const { steps, lost } = stepsTo(text(want.at)), here = steps[steps.length - 1].k, at = here.path;
        const out = { title, at, crumbs: steps.map((one) => ({ at: one.k.path, name: one.up ? visible(one.name) : label })), notes };
        if (lost) notes.push("There is no such key in this hive, so the nearest one above it is shown.");
        if (!at) {
          if (replayed) notes.push(replayed);
          if (h.short) notes.push("The file is shorter than the hive says it is, so what was in the missing part could not be read.");
          if (total < 0) total = h.count();
          if (!q) notes.push(`This hive has ${many(total, "key")}.`);
        } else if (here.t && !q) notes.push(`This key last changed on ${stamp(here.t)}. Windows keeps one time for a key and all its values.`);

        // What is listed, before it is put in order: `key` gives what a column is sorted by, and `row` the row itself.
        let list, columns, kinds, filter, key, row;
        if (q) {
          const found = search(q, steps);
          columns = FOUND; filter = "in"; kinds = SEARCHED;
          list = found.hits.map((hit) => ({ hit, kind: !hit.off ? "key" : hit.name ? "name" : "text" }));
          const full = (one) => {
            if (one.cells) return one;
            const { step, off } = one.hit, path = pathOf(step), k = h.at(step.off, ""), v = off ? h.value(off) : null, said = v ? valueOf(h, hive, path, v) : null;
            one.at = path;
            one.cells = [SEARCHED.find(([id]) => id === one.kind)[1], shorten(visible(path) || label, MOST.cell), shorten(said ? said.name : visible(k ? k.name : ""), MOST.cell), said ? said.short : k ? holds(k) : "", k ? k.t : 0];
            one.more = [...(said ? said.more : []), { label: "Where", value: whereIs(path, said ? said.name : "") }, ...(k && k.t ? [{ label: "Key last changed", value: stamp(k.t) }] : [])];
            return one;
          };
          key = (one, i) => { const cell = full(one).cells[i]; return typeof cell === "string" ? cell.toLowerCase() : cell; };
          row = (one) => { const { cells, more, at } = full(one); return { cells, more, at }; };
          if (found.stopped === "time") { if (total < 0) total = h.count(); notes.push(`The search stopped after ${MOST.seconds} seconds, with ${thousands(found.keys)} of the hive's ${many(total, "key")} looked at. Step into a key first to search only what is under it.`); }
          else if (found.stopped === "many") notes.push(`The search stopped at ${thousands(MOST.hits)} matches. Search for more of the name, or step into a key first.`);
          else if (found.stopped === "tired") notes.push("The search stopped early: the hive is damaged, or far larger than a hive should be.");
        } else {
          const values = [...h.values(here).values()], types = new Set(values.map((v) => v.type));
          columns = COLUMNS; filter = "type"; kinds = types.size > 1 ? [...types].sort((a, b) => a - b).map((type) => [typeName(type), typeName(type)]) : [];
          list = values.map((v) => ({ v, kind: typeName(v.type) }));
          const full = (one) => one.said || (one.said = valueOf(h, hive, at, one.v));
          key = (one, i) => i === 2 && isNumber(one.v.type) && !secret(hive, at, one.v) ? h.num(one.v) || 0 : [full(one).name, full(one).type, full(one).short][i].toLowerCase();
          row = (one) => { const said = full(one); return { cells: [shorten(said.name, MOST.cell), said.type, said.short], more: [...said.more, { label: "Where", value: whereIs(at, said.name) }] }; };
          if (here.count > MOST.values) notes.push(`Only the first ${thousands(MOST.values)} values of this key are listed: it has ${thousands(here.count)}.`);

          out.branches = [];
          if (!at) for (const [place, name, note] of GOOD[hive] || []) {
            const k = h.key(place.replace(/^CCS(?=\\)/, ccs || "ControlSet001"));
            if (k) out.branches.push({ at: k.path, name, note, t: k.t, group: "Good places to look" });
          }
          const kids = h.subkeys(here, MOST.branches - out.branches.length);
          for (const k of kids) out.branches.push(at ? branch(k) : { ...branch(k), group: "Every key" });
          if (kids.length < here.subkeys && kids.length >= MOST.branches - 40) notes.push(`Only the first ${thousands(kids.length)} of the ${thousands(here.subkeys)} keys here are listed. Search to find any of the others.`);
        }

        const counts = new Map();
        for (const one of list) counts.set(one.kind, (counts.get(one.kind) || 0) + 1);
        const options = kinds.filter(([id]) => counts.has(id)).map(([value, label]) => ({ value, label, n: counts.get(value) })), only = chosen(filter);
        if (options.length > 1) out.filters = [{ id: filter, label: q ? "Found in" : "Type", options }];
        if (only) list = list.filter((one) => only.has(one.kind));
        const by = columns.findIndex((column) => column.id === want.sort);
        if (by >= 0) {
          const sign = want.desc === false ? 1 : -1, keys = new Map(list.map((one) => [one, key(one, by)]));
          const compare = (a, b) => typeof a === typeof b ? (a < b ? -1 : a > b ? 1 : 0) : typeof a === "number" ? -1 : 1; // numbers before text
          list.sort((a, b) => sign * compare(keys.get(a), keys.get(b)));
        }
        out.columns = columns;
        out.rows = list.slice(offset, offset + limit).map(row);
        out.total = list.length;
        if (hive === "SAM" && /(?:^|\\)Users\\[0-9a-f]{8}$/i.test(at)) notes.push("What is hidden here holds the account's password hashes. Its sign-in times are with the other records of the machine.");
        if (h.tired()) notes.push("Reading stopped early: the hive is damaged, or far larger than a hive should be.");
        return out;
      }
      return { view };
    }
    return { read, look, parse, replay };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).registry = reader;
})(typeof window !== "undefined" ? window : globalThis);
