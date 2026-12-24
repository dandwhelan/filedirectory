// Writes made-up Windows registry hives in the real format, for the demo and the tests. Windows' own
// offline registry library opens what this writes (tests/test_evidence_registry.py checks every key and value).
//
//   const make = TRAWL_MAKERS.registry();
//   const bytes = make.hive({ keys: {
//     "ControlSet001\\Services\\Backup": { t: 1773358800, values: { ImagePath: make.expand("%SystemRoot%\\b.exe"), Start: 2 } },
//     "ControlSet001\\Services\\bam\\State\\UserSettings\\S-1-5-21-1-2-3-1001": { values: { "\\Device\\HarddiskVolume2\\x.exe": make.bam(1773358800) } },
//   } });
//
// `keys` is each key's path and, when wanted, `t` (when it was last written, Unix seconds) and its `values`.
// The keys above a named key are made too. A key with no `t` takes the hive's (`t` beside `keys`, else
// 2026-01-01). Other things `hive` takes: `name` (the first key's name, "ROOT"), `dirty` (true for a hive
// that was not closed cleanly) and `minor` (3 for the older format with no data in pieces).
//
// A value: a string is REG_SZ, a number REG_DWORD, a bigint REG_QWORD, a Uint8Array REG_BINARY, an array of
// strings REG_MULTI_SZ, and { type, data } anything else: `type` a number or "sz", "expand", "binary",
// "dword", "multi" or "qword", `data` any of the above. The value named "" is a key's default value.
//
// The other functions build values Windows writes in a format of its own, from plain ones:
//   userAssist({ count, focus, focusMs, last })   a UserAssist entry; rot13(name) is the name it goes under
//   bam(last)                                     a BAM entry
//   usbTime(when)                                 one of a USB drive's times (Properties\{83da6326-...}\0064)
//   shimCache([{ path, modified }], windows)      the AppCompatCache value; windows is 10 (also 11) or 8
//   officeItem(path, when)                        an Office "File MRU" item
//   systemTime("2026-03-12 23:40:00")             a SYSTEMTIME, as NetworkList keeps its dates
//   mruList([2, 0, 1])  recentDoc(name)           MRUListEx, and one RecentDocs entry
//   samUser({ lastSignIn, passwordSet, lastFailed, signIns, off, rid })   a local account's F value
//   samRid(rid)                                   the value under SAM ... Names\<name>: nothing but a type
//   samMachine(a, b, c)                           the Account key's V value, ending with the machine's SID
//   fileTime(when)  wide(text)  expand(text)      a FILETIME, UTF-16 text ending in a zero, REG_EXPAND_SZ
//
// The places File Explorer writes down, as "shell items". An item is one of
//   "This PC", "Network", "Home", "Desktop", "Documents", "Downloads", "Control Panel", "Libraries", "OneDrive", "User folder"
//   "E:\\"  "\\\\FS01"  "\\\\FS01\\Finance"            a drive, a server, a share
//   "Payroll"                                       a folder, with no times
//   { name: "Payroll 2026", created, modified, accessed, file: true, size, short: "PAYROL~1", version }
//                                                   a folder or file; all but the name may be left out. version is the
//                                                   layout: 9 (Windows 10 and 11, the usual), 8, 7 or 3 (Windows XP)
//   a Uint8Array                                    any other item, as it is, without its length
// and the functions that take them are
//   shellItem(item)                                 one item: a value of a BagMRU key
//   shellItems([item, item, ...])                   a path as a list of items: a value under OpenSavePidlMRU
//   lastVisited("notepad.exe", [item, ...])         a value of LastVisitedPidlMRU
//   newestFirst([bytes, bytes, ...])                the values of a list kept in order: MRUListEx, 0, 1, ...
//   bag([{ items: [item, ...], t }], place)         a whole BagMRU tree, as keys for `hive`. Each entry is a folder by its
//                                                   path and when it was opened; the folders above it are made too, and
//                                                   the key times and orders are what Windows would leave. place is
//                                                   "UsrClass.dat" (the usual), "NTUSER.DAT" or a key's path
// So a USB drive's folder opened at 23:50 is
//   make.hive({ keys: { ...make.bag([{ items: ["This PC", "E:\\", { name: "Payroll", modified: 1773300000 }], t: 1773359400 }]) } })
// typedUrls([{ url, t }]) gives the two keys of Internet Explorer's typed addresses, newest first. PuTTY and WinSCP
// sessions and the time zone are plain values: see tests/evidence_registry.js for all of them in use.
//
// A machine copied while it runs has hives that are behind the times, with the newest changes in the .LOG1 and
// .LOG2 files beside each. `behind` makes all three from the same hive at several moments, oldest first:
//   const { bytes, logs } = make.behind([make.hive({ keys: before }), make.hive({ keys: after }), make.hive({ keys: later })]);
// bytes is the oldest, marked as not closed cleanly, and logs is [log1, log2], a set of changes for each later moment.
// A second argument may have: first (the number of the first set, 41), numbers (each set's own number, to leave a gap),
// split (how many sets go in the first log; the rest go in the second, which is empty when there are none),
// swap (true for the older sets in .LOG2) and old (true for the kind of log Windows 8 and before kept: one set, in .LOG1).
//
// Times are Unix seconds. A shell item keeps its times to two seconds.
(function (root) {
  "use strict";
  function maker() {
    const NONE = 0xffffffff, PIECE = 16344, LEAF = 507; // Windows puts at most 507 subkeys in one list
    const TYPES = { none: 0, sz: 1, expand: 2, binary: 3, dword: 4, multi: 7, qword: 11 };
    // The permissions offreg.dll gives a new key: the system and administrators may change it, everyone may read it.
    const SECURITY = "010004807000000080000000000000001400000002005c0004000000000214003f000f00010100000000000512000000000218003f000f0001020000000000052000000020020000"
      + "0002140019000200010100000000000100000000000214001900020001010000000000050c0000000102000000000005200000002002000001020000000000052000000020020000";

    const bytesOf = (hex) => Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
    const join = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
    const le = (value, size) => { const out = new Uint8Array(size); let v = BigInt(value); for (let i = 0; i < size; i++, v >>= 8n) out[i] = Number(v & 255n); return out; };
    function wide(text, end = true) {
      const out = new Uint8Array((text.length + (end ? 1 : 0)) * 2);
      for (let i = 0; i < text.length; i++) { out[i * 2] = text.charCodeAt(i) & 255; out[i * 2 + 1] = text.charCodeAt(i) >> 8; }
      return out;
    }
    const ticks = (when) => when ? BigInt(Math.round(when * 1000)) * 10000n + 116444736000000000n : 0n;
    const fileTime = (when) => le(ticks(when), 8);
    const expand = (text) => ({ type: 2, data: text });

    function encode(value) {
      if (typeof value === "string") return { type: 1, data: wide(value) };
      if (typeof value === "number") return { type: 4, data: le(value >>> 0, 4) };
      if (typeof value === "bigint") return { type: 11, data: le(BigInt.asUintN(64, value), 8) };
      if (value instanceof Uint8Array) return { type: 3, data: value };
      if (Array.isArray(value)) return { type: 7, data: join(...value.map((s) => wide(s)), new Uint8Array(2)) };
      if (!value || value.data === undefined) throw new Error("A value must be a string, a number, a bigint, bytes, a list of strings or { type, data }.");
      const type = typeof value.type === "number" ? value.type >>> 0 : TYPES[value.type];
      if (type === undefined) throw new Error("There is no value type called " + value.type + ".");
      return { type, data: typeof value.data === "number" && type === 11 ? le(value.data, 8) : encode(value.data).data };
    }

    // Windows compares names in capitals, one UTF-16 unit at a time.
    const upper = (name) => Array.from({ length: name.length }, (unused, i) => { const up = name[i].toUpperCase(); return up.length === 1 ? up : name[i]; }).join("");
    // A name with only Latin-1 letters is kept one byte a letter.
    const named = (name) => /^[\x00-\xff]*$/.test(name) ? { bytes: Uint8Array.from(name, (c) => c.charCodeAt(0)), short: true } : { bytes: wide(name, false), short: false };

    // The header ends with a sum of what is before it.
    function checked(b) {
      const dv = new DataView(b.buffer);
      let sum = 0;
      for (let o = 0; o < 508; o += 4) sum ^= dv.getUint32(o, true);
      dv.setUint32(508, sum === -1 ? 0xfffffffe : sum === 0 ? 1 : sum >>> 0, true);
      return b;
    }

    function hive({ keys = {}, name = "ROOT", t = 1767225600, dirty = false, minor = 5 } = {}) {
      const node = (called) => ({ name: called, order: upper(called), t, values: new Map(), kids: new Map() });
      const top = node(name);
      let count = 1;
      for (const [path, want] of Object.entries(keys)) {
        let at = top;
        for (const part of path.split("\\").filter(Boolean)) {
          if (!at.kids.has(upper(part))) { at.kids.set(upper(part), node(part)); count++; }
          at = at.kids.get(upper(part));
        }
        if (want && want.t) at.t = want.t;
        for (const [called, value] of Object.entries((want && want.values) || {})) at.values.set(called, encode(value));
      }

      // Cells are handed out one after another. A bin is 4,096 bytes, or as many times that as its first cell needs.
      const bins = [];
      let room = 0, size = 0;
      function cell(length) {
        const whole = (length + 4 + 7) & ~7;
        if (whole > room) { const bin = Math.ceil((whole + 32) / 4096) * 4096; bins.push({ at: size, size: bin, cells: [] }); size += bin; room = bin - 32; }
        const bin = bins[bins.length - 1], made = { off: bin.at + bin.size - room, whole, b: new Uint8Array(whole - 4) };
        made.dv = new DataView(made.b.buffer);
        bin.cells.push(made);
        room -= whole;
        return made;
      }
      const tag = (made, letters) => { made.b[0] = letters.charCodeAt(0); made.b[1] = letters.charCodeAt(1); };
      const offsets = (list) => { const made = cell(list.length * 4); list.forEach((off, i) => made.dv.setUint32(i * 4, off, true)); return made.off; };

      function value(called, { type, data }) {
        const as = named(called), made = cell(0x14 + as.bytes.length);
        tag(made, "vk");
        made.dv.setUint16(2, as.bytes.length, true);
        made.dv.setUint32(12, type, true);
        made.dv.setUint16(0x10, as.short && called ? 1 : 0, true);
        made.b.set(as.bytes, 0x14);
        if (data.length <= 4) { // four bytes or fewer are kept in the place of the offset
          made.dv.setUint32(4, (0x80000000 | data.length) >>> 0, true);
          made.b.set(data, 8);
          return made.off;
        }
        made.dv.setUint32(4, data.length, true);
        if (data.length <= PIECE || minor < 4) { const held = cell(data.length); held.b.set(data); made.dv.setUint32(8, held.off, true); return made.off; }
        // In pieces. Windows gives every piece a whole 16,344 bytes, the last one too, and drops a value whose pieces are smaller.
        const pieces = [];
        for (let o = 0; o < data.length; o += PIECE) { const held = cell(PIECE); held.b.set(data.subarray(o, o + PIECE)); pieces.push(held.off); }
        const big = cell(8);
        tag(big, "db");
        big.dv.setUint16(2, pieces.length, true);
        big.dv.setUint32(4, offsets(pieces), true);
        made.dv.setUint32(8, big.off, true);
        return made.off;
      }
      // A list of subkeys: each one's offset and the hash of its name, 37 times the hash so far plus the letter.
      function list(kids, cells) {
        const made = cell(4 + kids.length * 8);
        tag(made, "lh");
        made.dv.setUint16(2, kids.length, true);
        kids.forEach((kid, i) => {
          let hash = 0;
          for (let c = 0; c < kid.order.length; c++) hash = (Math.imul(hash, 37) + kid.order.charCodeAt(c)) >>> 0;
          made.dv.setUint32(4 + i * 8, cells[i].off, true);
          made.dv.setUint32(8 + i * 8, hash, true);
        });
        return made.off;
      }
      function lists(kids, cells) {
        if (kids.length <= LEAF) return list(kids, cells);
        const parts = [];
        for (let i = 0; i < kids.length; i += LEAF) parts.push(list(kids.slice(i, i + LEAF), cells.slice(i, i + LEAF)));
        const made = cell(4 + parts.length * 4);
        tag(made, "ri");
        made.dv.setUint16(2, parts.length, true);
        parts.forEach((off, i) => made.dv.setUint32(4 + i * 4, off, true));
        return made.off;
      }
      const keyCell = (k) => cell(0x4c + named(k.name).bytes.length);
      const longest = (list, size) => list.reduce((most, one) => Math.max(most, size(one)), 0);
      function key(k, made, parent, security) {
        const as = named(k.name), kids = [...k.kids.values()].sort((a, b) => a.order < b.order ? -1 : a.order > b.order ? 1 : 0), d = made.dv;
        const held = [...k.values].map(([called, v]) => value(called, v)), cells = kids.map(keyCell);
        tag(made, "nk");
        d.setUint16(2, (as.short ? 0x20 : 0) | (parent === NONE ? 0x0c : 0), true); // the first key is marked as the hive's own
        d.setBigUint64(4, ticks(k.t), true);
        d.setUint32(0x10, parent, true);
        d.setUint32(0x14, kids.length, true);
        d.setUint32(0x1c, kids.length ? lists(kids, cells) : NONE, true);
        d.setUint32(0x20, NONE, true);
        d.setUint32(0x24, held.length, true);
        d.setUint32(0x28, held.length ? offsets(held) : NONE, true);
        d.setUint32(0x2c, security, true);
        d.setUint32(0x30, NONE, true);
        d.setUint32(0x34, longest(kids, (kid) => kid.name.length * 2), true); // the longest subkey name, value name and data
        d.setUint32(0x3c, longest([...k.values.keys()], (called) => called.length * 2), true);
        d.setUint32(0x40, longest([...k.values.values()], (v) => v.data.length), true);
        d.setUint16(0x48, as.bytes.length, true);
        made.b.set(as.bytes, 0x4c);
        kids.forEach((kid, i) => key(kid, cells[i], made.off, security));
      }
      const first = keyCell(top), descriptor = bytesOf(SECURITY), sk = cell(20 + descriptor.length);
      tag(sk, "sk");
      sk.dv.setUint32(4, sk.off, true);  // the only one, so the one before it and the one after it are itself
      sk.dv.setUint32(8, sk.off, true);
      sk.dv.setUint32(12, count, true);  // how many keys use it
      sk.dv.setUint32(16, descriptor.length, true);
      sk.b.set(descriptor, 20);
      key(top, first, NONE, sk.off);

      const out = new Uint8Array(4096 + size), dv = new DataView(out.buffer);
      out.set([0x72, 0x65, 0x67, 0x66]); // "regf"
      dv.setUint32(4, dirty ? 2 : 1, true); // the two numbers match when the hive was closed cleanly
      dv.setUint32(8, 1, true);
      dv.setBigUint64(12, ticks(t), true);
      dv.setUint32(0x14, 1, true);
      dv.setUint32(0x18, minor, true);
      dv.setUint32(0x20, 1, true);
      dv.setUint32(0x24, first.off, true);
      dv.setUint32(0x28, size, true);
      dv.setUint32(0x2c, 1, true);
      checked(out);
      for (const bin of bins) {
        const start = 4096 + bin.at;
        let o = start + 32;
        out.set([0x68, 0x62, 0x69, 0x6e], start); // "hbin"
        dv.setUint32(start + 4, bin.at, true);
        dv.setUint32(start + 8, bin.size, true);
        if (!bin.at) dv.setBigUint64(start + 20, ticks(t), true);
        for (const made of bin.cells) { dv.setInt32(o, -made.whole, true); out.set(made.b, o + 4); o += made.whole; }
        if (o < start + bin.size) dv.setInt32(o, start + bin.size - o, true); // what is left of the bin is one free cell
      }
      return out;
    }

    // ---- the logs beside a hive
    // The hash Windows puts on each set of changes: Marvin32, with a starting number that is always the same.
    function marvin(b, from, to) {
      const dv = new DataView(b.buffer), turn = (v, by) => (v << by) | (v >>> (32 - by));
      let lo = 0x7a4e55c5, hi = 0x82ef4d88 | 0, rest = 0x80, o = from;
      const mix = (v) => { lo = (lo + v) | 0; hi ^= lo; lo = (turn(lo, 20) + hi) | 0; hi = turn(hi, 9) ^ lo; lo = (turn(lo, 27) + hi) | 0; hi = turn(hi, 19); };
      for (; o + 4 <= to; o += 4) mix(dv.getInt32(o, true));
      for (let i = to - 1; i >= o; i--) rest = (rest << 8) | b[i];
      mix(rest); mix(0);
      return join(le(lo >>> 0, 4), le(hi >>> 0, 4));
    }
    // A hive's header with other numbers in it. A log starts with the same one, cut to 512 bytes, with its own type.
    function header(b, one, two, type, length) {
      const out = b.slice(0, length), dv = new DataView(out.buffer);
      dv.setUint32(4, one, true);
      dv.setUint32(8, two, true);
      dv.setUint32(0x1c, type, true);
      return checked(out);
    }
    // Where a hive has changed since it was as `from`, in whole pages of 4,096 bytes: [offset after the header, length], ...
    function changes(from, to) {
      const out = [];
      for (let o = 4096; o < to.length; o += 4096) {
        if (o + 4096 <= from.length && to.subarray(o, o + 4096).every((c, i) => c === from[o + i])) continue;
        const last = out[out.length - 1];
        if (last && last[0] + last[1] === o - 4096) last[1] += 4096; else out.push([o - 4096, 4096]);
      }
      return out;
    }
    function behind(moments, { first = 41, numbers = moments.slice(1).map((unused, i) => first + i), split = numbers.length, swap = false, old = false } = {}) {
      const bytes = join(header(moments[0], first, first - 1, 0, 4096), moments[0].subarray(4096));
      if (old) {
        // A log of the older kind: "DIRT", then a bit for every 512 bytes of the hive that changed, then those bytes.
        const now = moments[moments.length - 1], places = changes(moments[0], now), bits = new Uint8Array(Math.ceil((4 + (now.length - 4096) / 4096) / 512) * 512);
        bits.set([0x44, 0x49, 0x52, 0x54]);
        for (const [o, n] of places) for (let at = o / 512; at < (o + n) / 512; at++) bits[4 + (at >> 3)] |= 1 << (at & 7);
        return { bytes, logs: [join(header(now, first, first, 1, 512), bits, ...places.map(([o, n]) => now.subarray(4096 + o, 4096 + o + n)), new Uint8Array(4096 - 512 - bits.length % 4096)), new Uint8Array(0)] };
      }
      const log = (from, to) => {
        const out = from < to ? [header(bytes, numbers[from], numbers[from], 6, 512)] : [];
        let end = 512;
        for (let i = from; i < to; i++) {
          // One set: its header, where each changed place is, the bytes themselves, and nothing up to the next 4,096.
          const now = moments[i + 1], places = changes(moments[i], now), used = 40 + places.length * 8 + places.reduce((n, [, size]) => n + size, 0);
          const whole = Math.ceil((end + used) / 4096) * 4096 - end, set = new Uint8Array(whole), dv = new DataView(set.buffer);
          set.set([0x48, 0x76, 0x4c, 0x45]); // "HvLE"
          [whole, 0, numbers[i], now.length - 4096, places.length].forEach((n, at) => dv.setUint32(4 + at * 4, n, true));
          let o = 40 + places.length * 8;
          places.forEach(([at, size], n) => { dv.setUint32(40 + n * 8, at, true); dv.setUint32(44 + n * 8, size, true); set.set(now.subarray(4096 + at, 4096 + at + size), o); o += size; });
          set.set(marvin(set, 40, whole), 24);
          set.set(marvin(set, 0, 32), 32);
          out.push(set);
          end += whole;
        }
        return join(...out);
      };
      const logs = [log(0, split), log(split, numbers.length)];
      return { bytes, logs: swap ? logs.reverse() : logs };
    }

    // ---- values Windows writes in a format of its own
    const rot13 = (s) => s.replace(/[a-z]/gi, (ch) => String.fromCharCode(ch.charCodeAt(0) + (ch.toLowerCase() < "n" ? 13 : -13)));
    function userAssist({ count = 1, focus = 0, focusMs = 0, last = 0 } = {}) {
      const out = new Uint8Array(72);
      out.set(le(count, 4), 4);
      out.set(le(focus, 4), 8);
      out.set(le(focusMs, 4), 12);
      out.set(fileTime(last), 60);
      return out;
    }
    const bam = (last) => join(fileTime(last), new Uint8Array(8), le(2, 4), new Uint8Array(4));
    const usbTime = (when) => ({ type: 0xffff0010, data: fileTime(when) });
    function shimCache(entries, windows = 10) {
      const header = new Uint8Array(windows === 8 ? 128 : 52);
      header.set(le(header.length, 4));
      if (windows !== 8) header.set(le(entries.length, 4), 24);
      return join(header, ...entries.map(({ path, modified = 0, data = new Uint8Array(0) }) => {
        const name = wide(path, false);
        const body = windows === 8 ? join(le(name.length, 2), name, le(0, 2), le(2, 4), le(0, 4), fileTime(modified), le(data.length, 4), data)
          : join(le(name.length, 2), name, fileTime(modified), le(data.length, 4), data);
        return join(Uint8Array.from("10ts", (c) => c.charCodeAt(0)), new Uint8Array(4), le(body.length, 4), body);
      }));
    }
    const officeItem = (path, when) => `[F00000000][T${ticks(when).toString(16).toUpperCase().padStart(16, "0")}][O00000000]*${path}`;
    function systemTime(text) {
      const m = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)$/.exec(text);
      if (!m) throw new Error("A time is written as 2026-03-12 23:40:00.");
      const day = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).getUTCDay();
      return join(...[+m[1], +m[2], day, +m[3], +m[4], +m[5], +m[6], 0].map((part) => le(part, 2)));
    }
    const mruList = (order) => join(...order.map((i) => le(i, 4)), le(NONE, 4));
    // The name, then the shortcut Windows keeps with it: here only enough of one to have a length.
    const recentDoc = (name) => join(wide(name), le(wide(name + ".lnk").length + 16, 2), new Uint8Array(14), wide(name + ".lnk"));
    function samUser({ lastSignIn = 0, passwordSet = 0, lastFailed = 0, signIns = 0, off = false, rid = 1001 } = {}) {
      const out = new Uint8Array(80);
      out.set(le(0x00020003, 4), 0);
      out.set(fileTime(lastSignIn), 8);
      out.set(fileTime(passwordSet), 24);
      out.set(fileTime(lastFailed), 40);
      out.set(le(rid, 4), 48);
      out.set(le(513, 4), 52);
      out.set(le(off ? 0x211 : 0x210, 2), 56);
      out.set(le(signIns, 2), 66);
      return out;
    }
    const samRid = (rid) => ({ type: rid, data: new Uint8Array(0) });
    const samMachine = (a, b, c) => join(new Uint8Array(64), bytesOf("010400000000000515000000"), le(a, 4), le(b, 4), le(c, 4));

    // ---- shell items
    const GUIDS = { "This PC": ["20D04FE0-3AEA-1069-A2D8-08002B30309D", 0x50], Network: ["F02C1A0D-BE21-4350-88B0-7367FC96EF3C", 0x58], Home: ["F874310E-B6B7-47DC-BC84-B9E6B38F5903", 0x40],
      Desktop: ["B4BFCC3A-DB2C-424C-B029-7FE99A87C641", 0x48], Documents: ["D3162B92-9365-467A-956B-92703ACA08AF", 0x48], Downloads: ["088E3905-0323-4B02-9826-5D99428E115F", 0x48],
      "Control Panel": ["26EE0668-A00A-44D7-9371-BEB064C98683", 0x70], Libraries: ["031E4825-7B94-4DC3-B131-E946B44C8DD5", 0x42], OneDrive: ["018D5C66-4533-4307-9B53-224DE2ED1FE6", 0x48],
      "User folder": ["59031A47-3F72-44A7-89C5-5595FE6B30EE", 0x49] };
    const guid = (text) => { const b = bytesOf(text.replace(/-/g, "")); return join(b.slice(0, 4).reverse(), b.slice(4, 6).reverse(), b.slice(6, 8).reverse(), b.slice(8)); };
    // One byte a letter, with "_" for a letter that has none, ending in a zero.
    const narrow = (text) => Uint8Array.from(text + "\0", (c) => (c.charCodeAt(0) < 128 ? c.charCodeAt(0) : 95));
    function fatTime(when) {
      if (!when) return new Uint8Array(4);
      const d = new Date(when * 1000);
      return join(le(((d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate(), 2), le((d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1), 2));
    }
    const shortName = (name) => {
      const cut = name.lastIndexOf("."), plain = (s) => s.toUpperCase().replace(/[^A-Z0-9_-]/g, ""), ending = cut > 0 ? plain(name.slice(cut + 1)).slice(0, 3) : "", start = plain(cut > 0 ? name.slice(0, cut) : name);
      return /^[\w-]{1,8}(?:\.\w{1,3})?$/.test(name) ? name : (start.slice(0, 6) || "FOLDER") + "~1" + (ending ? "." + ending : "");
    };
    const sized = (body) => join(le(body.length + 2, 2), body);
    function item(one) {
      if (one instanceof Uint8Array) return sized(one);
      if (typeof one === "string") {
        if (GUIDS[one]) return sized(join(Uint8Array.of(0x1f, GUIDS[one][1]), guid(GUIDS[one][0])));
        if (/^[A-Za-z]:\\$/.test(one)) return sized(join(Uint8Array.of(0x2f), narrow(one), new Uint8Array(18)));
        if (/^\\\\[^\\]+$/.test(one)) return sized(join(Uint8Array.of(0x42, 0, 0), narrow(one), new Uint8Array(2)));
        if (/^\\\\[^\\]+\\[^\\]+$/.test(one)) return sized(join(Uint8Array.of(0xc3, 1, 0x81), narrow(one), narrow("Microsoft Network"), new Uint8Array(2)));
        return item({ name: one });
      }
      const { name, short = shortName(name), created = 0, modified = 0, accessed = 0, file = false, size = 0, version = 9 } = one, first = narrow(short);
      const head = join(Uint8Array.of(file ? 0x32 : 0x31, 0), le(size, 4), fatTime(modified), le(file ? 0x20 : 0x10, 2), first, new Uint8Array(first.length & 1));
      // The block marked BEEF0004: two more times, the long name, and last how far into the item the block starts.
      const middle = version < 7 ? le(0, 2) : join(le(0, 2), new Uint8Array(16), le(0, 2), new Uint8Array(version >= 9 ? 8 : version === 8 ? 4 : 0));
      const block = join(le(version, 2), le(0xbeef0004, 4), fatTime(created), fatTime(accessed), le({ 3: 0x14, 7: 0x26, 8: 0x2a }[version] || 0x2e, 2), middle, wide(name), le(head.length + 2, 2));
      return sized(join(head, le(block.length + 2, 2), block));
    }
    const END = new Uint8Array(2);
    const shellItem = (one) => join(item(one), END);
    const shellItems = (list) => join(...list.map(item), END);
    const lastVisited = (program, list) => join(wide(program), shellItems(list));
    const newestFirst = (list) => ({ MRUListEx: mruList(list.map((unused, i) => i)), ...Object.fromEntries(list.map((one, i) => [i, one])) });
    function bag(visits, place = "UsrClass.dat") {
      const at = { "UsrClass.dat": "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", "NTUSER.DAT": "Software\\Microsoft\\Windows\\Shell\\BagMRU" }[place] || place, keys = {};
      const top = { kids: new Map(), t: 0 };
      for (const { items, t = 0 } of visits) {
        let here = top;
        for (const one of items) {
          const called = one instanceof Uint8Array ? one.join() : (one.name || one).toLowerCase();
          if (!here.kids.has(called)) here.kids.set(called, { item: one, kids: new Map(), t: 0 });
          const next = here.kids.get(called);
          if (typeof one === "object") next.item = one; // the fuller of two ways of giving the same folder
          next.t = Math.max(next.t, t);
          here = next;
        }
      }
      // A folder's number is its place in the order they were first given; the newest opened comes first in MRUListEx.
      (function write(node, path, t) {
        const kids = [...node.kids.values()], order = kids.map((unused, i) => i).sort((a, b) => kids[b].t - kids[a].t);
        keys[path] = { t: kids.length ? kids[order[0]].t : t, values: { MRUListEx: mruList(order), ...Object.fromEntries(kids.map((kid, i) => [i, shellItem(kid.item)])) } };
        kids.forEach((kid, i) => write(kid, path + "\\" + i, kid.t));
      })(top, at, 0);
      return keys;
    }
    function typedUrls(list) {
      const under = "Software\\Microsoft\\Internet Explorer\\", t = Math.max(0, ...list.map((one) => one.t || 0)), each = (fn) => Object.fromEntries(list.map((one, i) => ["url" + (i + 1), fn(one)]));
      return { [under + "TypedURLs"]: { t, values: each((one) => one.url) }, [under + "TypedURLsTime"]: { t, values: each((one) => fileTime(one.t || 0)) } };
    }

    return { shellItem, shellItems, lastVisited, newestFirst, bag, typedUrls, hive, behind, fileTime, wide, expand, rot13, userAssist, bam, usbTime, shimCache, officeItem, systemTime, mruList, recentDoc, samUser, samRid, samMachine };
  }
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).registry = maker;
})(typeof window !== "undefined" ? window : globalThis);
