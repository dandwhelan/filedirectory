// Writes made-up shortcuts, jump lists and scheduled tasks in the real formats, for the demo and the tests.
// docs/evidence/links.js reads them, and so does Windows: a shortcut opens in the shell, a jump list as a
// compound file, a task in Task Scheduler. Each returns a Uint8Array. Times are Unix seconds, UTC. Nothing here
// is random, so the same words always give the same bytes.
//
//   const make = TRAWL_MAKERS.links();
//
//   make.shortcut({ target: "E:\\Payroll\\staff-list.xlsx",          // a path ending in \ is a folder
//     created: 1773133200, modified: 1773358800, accessed: 1773358800, size: 48200,   // the target's own, not the shortcut's
//     drive: "removable",            // or "fixed" (when left out), "network", "cd"
//     label: "BACKUP", serial: "1A2B-3C4D", machine: "ws01", args: "", name: "" })
//   // and, when asked for: icon: "C:\\Windows\\System32\\shell32.dll", iconIndex: 4, show: 7 (a button on the taskbar),
//   // admin: true, record: 48211 and sequence: 3 (the target's record in the $MFT), and with a machine
//   // mac: "02:00:5E:00:53:01", seen: 1773100000 (the card and the time in the numbers Windows follows a file by),
//   // movedFrom: true (it was on another drive when it was given them)
//   make.shortcut({ target: "\\\\FS01\\Finance\\Budget\\2026.xlsx", share: "\\\\FS01\\Finance", machine: "fs01" })
//   make.shortcut({ target: "Z:\\Budget\\2026.xlsx", share: "\\\\FS01\\Finance" })   // a share mapped as drive Z:
//
//   make.jumpList({ entries: [{ path: "C:\\Users\\j.example\\Documents\\notes.txt", t: 1773358800, count: 3, machine: "ws01" }] })
//     // an entry may also have pinned: true and anything shortcut() takes (drive, label, serial, share ...).
//     // version: 4 when left out (Windows 10); 1 is Windows 7 and 8, 6 is Windows 11.
//     // The file's name says whose list it is: 9b9cdc69c1c24e2b.automaticDestinations-ms is Notepad's.
//
//   make.task({ name: "Updater", date: 1773358800, author: "FS01\\j.example", command: "C:\\Users\\Public\\rclone.exe",
//     args: "copy D:\\Shares remote:backup", runAs: "SYSTEM", hidden: true,
//     handler: "{11111111-2222-3333-4444-555555555555}",   // a part of Windows, by its class id, in place of a command
//     trigger: "logon" })            // or "startup", "daily", "once", or { kind: "daily", at: 1773367200, every: 15 } (minutes)
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).links = function maker() {
    // ---- bytes
    const bytes = (...parts) => {
      let n = 0;
      for (const p of parts) n += p.length;
      const out = new Uint8Array(n);
      let o = 0;
      for (const p of parts) { out.set(p, o); o += p.length; }
      return out;
    };
    const zeros = (n) => new Uint8Array(n);
    const n16 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255);
    const n32 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
    const n64 = (v) => { const big = BigInt(v), out = new Uint8Array(8); for (let i = 0; i < 8; i++) out[i] = Number((big >> BigInt(i * 8)) & 0xffn); return out; };
    const fileTime = (seconds) => (seconds ? n64((BigInt(Math.floor(seconds)) + 11644473600n) * 10000000n) : zeros(8));
    const wide = (s) => { const out = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i * 2] = c & 255; out[i * 2 + 1] = c >> 8; } return out; };
    const isPlain = (s) => /^[\x20-\x7e]*$/.test(s);
    const plain = (s) => Uint8Array.from(s, (c) => (c.charCodeAt(0) >= 0x20 && c.charCodeAt(0) < 0x7f ? c.charCodeAt(0) : 0x5f)); // what is not ASCII becomes _
    const z = (s) => bytes(plain(s), zeros(1)), zw = (s) => bytes(wide(s), zeros(2));
    // Made-up numbers that are always the same for the same words.
    const hash = (text, seed) => { let h = (0x811c9dc5 ^ seed) >>> 0; for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193) >>> 0; return h; };
    const guid = (text, seed) => bytes(n32(hash(text, seed)), n32(hash(text, seed + 1)), n32(hash(text, seed + 2)), n32(hash(text, seed + 3)));
    // A GUID of the first kind: a time, in 100 ns from 15 October 1582, and the address of a network card.
    const timeGuid = (seconds, mac, turn) => { const t = (BigInt(Math.floor(seconds)) + 12219292800n) * 10000000n; return bytes(n32(Number(t & 0xffffffffn)), n16(Number((t >> 32n) & 0xffffn)), n16(0x1000 | Number((t >> 48n) & 0xfffn)), Uint8Array.of(0x80 | ((turn >>> 8) & 0x3f), turn & 255), Uint8Array.from(String(mac).split(/[:-]/), (x) => parseInt(x, 16))); };
    const dosTime = (seconds) => {
      if (!seconds) return zeros(4);
      const d = new Date(seconds * 1000);
      return bytes(n16(((d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate()), n16((d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1)));
    };

    // ---- shortcut
    const DRIVES = { removable: 2, fixed: 3, network: 4, cd: 5 };
    // The name a file would have on a disk that only keeps eight letters and three: STAFF-~1.XLS.
    function shortName(name) {
      if (/^[A-Za-z0-9_$~!#%&'()@^{}-]{1,8}(?:\.[A-Za-z0-9_$~!#%&'()@^{}-]{1,3})?$/.test(name)) return name;
      const dot = name.lastIndexOf("."), strip = (s) => plainText(s).toUpperCase().replace(/[^A-Z0-9_$~!#%&'()@^{}-]/g, "");
      const base = strip(dot > 0 ? name.slice(0, dot) : name).slice(0, 6) || "_", ext = dot > 0 ? strip(name.slice(dot + 1)).slice(0, 3) : "";
      return base + "~1" + (ext ? "." + ext : "");
    }
    const plainText = (s) => String.fromCharCode(...plain(s));

    // The server a share is on, as the shell writes it since Windows Vista: three small stores of properties,
    // the middle one holding the server's name. Without this place the shell gives no path back for a share.
    function serverItem(server) {
      const store = (format, id, value) => bytes(n32(37 + value.length), plain("1SPS"), Uint8Array.from(format), n32(9 + value.length), n32(id), zeros(1), value, n32(0));
      const name = zw(server), stores = bytes(
        store([0x73, 0x43, 0xe5, 0x0a, 0xbe, 0x43, 0xad, 0x4f, 0x85, 0xe4, 0x69, 0xdc, 0x86, 0x33, 0x98, 0x6e], 11, bytes(n32(0x0b), Uint8Array.of(0xff, 0xff, 0, 0))),
        store([0x30, 0xf1, 0x25, 0xb7, 0xef, 0x47, 0x1a, 0x10, 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac], 10, bytes(n32(0x1f), n32(server.length + 1), name, zeros((4 - (name.length % 4)) % 4))),
        store([0x3a, 0xa4, 0xbd, 0xde, 0xb3, 0x37, 0x83, 0x43, 0x91, 0xe7, 0x44, 0x98, 0xda, 0x29, 0x95, 0xab], 3, bytes(n32(0x13), n32(0))), n32(0));
      const inner = bytes(n32(0x3b93afbb), n16(stores.length), Uint8Array.of(4, 0, 0, 0, 0, 0), stores, zeros(2));
      return bytes(n16(inner.length + 6), zeros(2), n16(inner.length), inner);
    }

    // The places the shell walks through to the target: This PC and the drive, or Network and the share, then
    // each folder and the file. The shell gives the target's path back from this list.
    function idList(path, share, isFolder, o) {
      const item = (body) => bytes(n16(body.length + 2), body);
      const parts = path.slice(share ? share.length + 1 : 3).split("\\").filter(Boolean);
      const drive = zeros(23);
      drive[0] = 0x2f;
      drive.set(plain(path.slice(0, 2).toUpperCase() + "\\"), 1);
      const items = share ? [item(Uint8Array.of(0x1f, 0x58, 0x0d, 0x1a, 0x2c, 0xf0, 0x21, 0xbe, 0x50, 0x43, 0x88, 0xb0, 0x73, 0x67, 0xfc, 0x96, 0xef, 0x3c)), serverItem(share.slice(2, share.indexOf("\\", 2))), item(bytes(Uint8Array.of(0xc3, 0, 0), z(share)))]
        : [item(Uint8Array.of(0x1f, 0x50, 0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d)), item(drive)];
      parts.forEach((name, i) => {
        const last = i === parts.length - 1, dir = !last || isFolder, short = z(shortName(name));
        const first = bytes(Uint8Array.of(dir ? 0x31 : 0x32, 0), n32(last && !dir ? o.size >>> 0 : 0), dosTime(last ? o.modified : o.created), n16(dir ? 0x10 : 0x20), short, zeros(short.length & 1));
        // The long name, in the block Windows 8.1 and later write (version 9).
        const block = bytes(n16(9), n32(0xbeef0004), dosTime(o.created), dosTime(o.accessed), n16(0x2e), zeros(2), last && o.record ? bytes(n32(o.record), n16(0), n16(o.sequence || 1)) : zeros(8), zeros(8), n16(0), zeros(4), zeros(4), zw(name), n16(2 + first.length));
        items.push(item(bytes(first, n16(block.length + 2), block)));
      });
      const all = bytes(...items, zeros(2));
      return bytes(n16(all.length), all);
    }

    function shortcut(o) {
      o = o || {};
      const given = String(o.target || ""), isRoot = /^[A-Za-z]:\\?$/.test(given), isFolder = isRoot || /\\$/.test(given);
      const path = isRoot ? given.slice(0, 2) + "\\" : given.replace(/\\$/, "");
      const letter = /^([A-Za-z]):\\/.exec(path), unc = /^\\\\[^\\]+\\[^\\]+/.exec(path);
      const share = o.share ? String(o.share).replace(/\\$/, "") : unc ? unc[0] : "";
      const args = o.args ? String(o.args) : "", title = o.name ? String(o.name) : "", label = o.label ? String(o.label) : "";
      const drive = typeof o.drive === "number" ? o.drive : DRIVES[o.drive] || (share ? 4 : 3);
      const serial = typeof o.serial === "string" ? parseInt(o.serial.replace(/[^0-9a-f]/gi, "") || "0", 16) >>> 0 : o.serial ? o.serial >>> 0 : hash(path.slice(0, 3).toUpperCase(), 7);
      const cut = path.lastIndexOf("\\"), parent = isFolder || cut < 0 ? "" : cut === 2 ? path.slice(0, 3) : path.slice(0, cut);

      // Where the target is: on a drive of this machine (its kind, serial number and label), or on a share.
      let info;
      if (!share) {
        const volume = isPlain(label) ? bytes(n32(16 + label.length + 1), n32(drive), n32(serial), n32(16), z(label))
          : bytes(n32(20 + (label.length + 1) * 2), n32(drive), n32(serial), n32(20), n32(20), zw(label));
        const both = !isPlain(path), head = both ? 36 : 28, base = z(path);
        const tail = bytes(volume, base, zeros(1), both ? bytes(zw(path), zeros(2)) : zeros(0));
        const baseAt = head + volume.length, restAt = baseAt + base.length;
        info = bytes(n32(head + tail.length), n32(head), n32(1), n32(head), n32(baseAt), n32(0), n32(restAt), both ? bytes(n32(restAt + 1), n32(restAt + 1 + (path.length + 1) * 2)) : zeros(0), tail);
      } else {
        const device = letter ? letter[1].toUpperCase() + ":" : "", rest = letter ? path.slice(3) : path.slice(share.length + 1);
        const both = !isPlain(share), names = bytes(z(share), device ? z(device) : zeros(0)), netHead = both ? 28 : 20;
        const net = bytes(n32(netHead + names.length + (both ? (share.length + 1) * 2 + (device ? 6 : 0) : 0)), n32(device ? 3 : 2), n32(netHead), n32(device ? netHead + share.length + 1 : 0), n32(0x00020000),
          both ? bytes(n32(netHead + names.length), n32(device ? netHead + names.length + (share.length + 1) * 2 : 0)) : zeros(0), names, both ? bytes(zw(share), device ? zw(device) : zeros(0)) : zeros(0));
        const wideRest = !isPlain(rest), head = wideRest ? 36 : 28, suffix = z(rest), restAt = head + net.length;
        const tail = bytes(net, suffix, wideRest ? zw(rest) : zeros(0));
        info = bytes(n32(head + tail.length), n32(head), n32(2), n32(0), n32(0), n32(head), n32(restAt), wideRest ? bytes(n32(0), n32(restAt + suffix.length)) : zeros(0), tail);
      }

      const ids = letter ? idList(path, "", isFolder, o) : unc && isPlain(share) ? idList(path, share, isFolder, o) : null;
      const text = (s) => bytes(n16(s.length), wide(s));
      const flags = (ids ? 1 : 0) | 2 | (title ? 4 : 0) | (parent ? 0x10 : 0) | (args ? 0x20 : 0) | (o.icon ? 0x40 : 0) | 0x80 | (o.admin ? 0x2000 : 0);
      const head = bytes(n32(0x4c), Uint8Array.of(1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46), n32(flags), n32(isFolder ? 0x10 : 0x20),
        fileTime(o.created), fileTime(o.accessed), fileTime(o.modified), n32(isFolder ? 0 : o.size >>> 0), n32(o.iconIndex || 0), n32(o.show || 1), zeros(12));
      // The tracker block: the machine the target was on, and numbers that follow the file if it is moved.
      const name = o.machine ? plain(String(o.machine).slice(0, 15)) : null, machine = zeros(16);
      if (name) machine.set(name);
      const file = o.mac ? timeGuid(o.seen || 0, o.mac, hash(path, 5)) : guid(path, 5);
      const tracker = name ? bytes(n32(0x60), n32(0xa0000003), n32(0x58), n32(0), machine, guid(path.slice(0, 3), 1), file, guid(o.movedFrom ? "another drive" : path.slice(0, 3), 1), file) : zeros(0);
      return bytes(head, ids || zeros(0), info, title ? text(title) : zeros(0), parent ? text(parent) : zeros(0), args ? text(args) : zeros(0), o.icon ? text(String(o.icon)) : zeros(0), tracker, zeros(4));
    }

    // ---- compound file
    // A small file system in one file, as [MS-CFB] has it, version 3 with 512-byte sectors: the table of
    // sectors, the directory, then the streams. A stream under 4,096 bytes goes in 64-byte pieces inside a
    // stream of its own (the mini stream), which has its own table.
    function compoundFile(streams) {
      const FREE = 0xffffffff, END = 0xfffffffe, n = streams.length;
      for (const s of streams) if (!s.name || s.name.length > 31) throw new Error("A stream's name must be 1 to 31 characters.");

      // The directory is a tree in name order: shorter names first, then by letters without their case. It is
      // red and black: every row full and black, except the last when it is not full, which is red.
      const order = streams.map((s, i) => ({ key: s.name.toUpperCase(), id: i + 1 })).sort((a, b) => a.key.length - b.key.length || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      const left = new Array(n + 1).fill(FREE), right = new Array(n + 1).fill(FREE), depth = new Array(n + 1).fill(0);
      let deepest = 0;
      const build = (lo, hi, d) => {
        if (lo > hi) return FREE;
        const mid = (lo + hi) >> 1, id = order[mid].id;
        depth[id] = d; deepest = Math.max(deepest, d);
        left[id] = build(lo, mid - 1, d + 1); right[id] = build(mid + 1, hi, d + 1);
        return id;
      };
      const top = build(0, n - 1, 0), full = n === 2 ** (deepest + 1) - 1;

      const small = streams.filter((s) => s.data.length && s.data.length < 4096), large = streams.filter((s) => s.data.length >= 4096);
      const pieces = (s) => Math.ceil(s.data.length / 64), blocks = (len) => Math.ceil(len / 512);
      const minis = small.reduce((sum, s) => sum + pieces(s), 0);
      const dirs = blocks((n + 1) * 128), fines = blocks(minis * 4), holds = blocks(minis * 64), rest = dirs + fines + holds + large.reduce((sum, s) => sum + blocks(s.data.length), 0);
      // The table must list itself too, and past 109 sectors of table, the sectors that list the table.
      let tables = 1, extra = 0;
      for (;;) {
        const needed = Math.ceil((tables + extra + rest) / 128), more = needed > 109 ? Math.ceil((needed - 109) / 127) : 0;
        if (needed === tables && more === extra) break;
        tables = needed; extra = more;
      }
      const total = tables + extra + rest, fat = new Uint32Array(tables * 128).fill(FREE), out = new Uint8Array((total + 1) * 512), view = new DataView(out.buffer);
      const put = (o, v) => view.setUint32(o, v >>> 0, true), at = (sector) => (sector + 1) * 512;
      const run = (from, len) => { for (let i = 0; i < len; i++) fat[from + i] = i === len - 1 ? END : from + i + 1; return len ? from : END; };
      for (let i = 0; i < tables; i++) fat[i] = 0xfffffffd;
      for (let i = 0; i < extra; i++) fat[tables + i] = 0xfffffffc;
      let next = tables + extra;
      const dirAt = run(next, dirs); next += dirs;
      const fineAt = run(next, fines); next += fines;
      const holdAt = run(next, holds); next += holds;

      // The small streams, one after another in 64-byte pieces, and their table.
      const starts = new Map();
      let piece = 0;
      for (const s of small) {
        starts.set(s, piece);
        out.set(s.data, at(holdAt) + piece * 64);
        for (let i = 0, len = pieces(s); i < len; i++) put(at(fineAt) + (piece + i) * 4, i === len - 1 ? END : piece + i + 1);
        piece += pieces(s);
      }
      for (let i = minis; i < fines * 128; i++) put(at(fineAt) + i * 4, FREE);
      for (const s of large) {
        const len = blocks(s.data.length);
        starts.set(s, run(next, len));
        out.set(s.data, at(next));
        next += len;
      }

      // The header.
      out.set(Uint8Array.of(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1), 0);
      view.setUint16(24, 0x3e, true); view.setUint16(26, 3, true); view.setUint16(28, 0xfffe, true); view.setUint16(30, 9, true); view.setUint16(32, 6, true);
      put(44, tables); put(48, dirAt); put(56, 4096); put(60, fineAt); put(64, fines); put(68, extra ? tables : END); put(72, extra);
      for (let i = 0; i < 109; i++) put(76 + i * 4, i < tables ? i : FREE);
      for (let i = 0; i < extra; i++) {
        for (let k = 0; k < 127; k++) { const t = 109 + i * 127 + k; put(at(tables + i) + k * 4, t < tables ? t : FREE); }
        put(at(tables + i) + 508, i === extra - 1 ? END : tables + i + 1);
      }
      for (let i = 0; i < fat.length; i++) put(at(Math.floor(i / 128)) + (i % 128) * 4, fat[i]);

      // The directory: the root, which owns the mini stream, then each stream.
      const entry = (i, name, type, black, l, r, child, start, size) => {
        const o = at(dirAt) + i * 128;
        out.set(wide(name), o);
        view.setUint16(o + 64, (name.length + 1) * 2, true);
        out[o + 66] = type; out[o + 67] = black ? 1 : 0;
        put(o + 68, l); put(o + 72, r); put(o + 76, child); put(o + 116, start); put(o + 120, size);
      };
      entry(0, "Root Entry", 5, true, FREE, FREE, top, holdAt, minis * 64);
      streams.forEach((s, i) => entry(i + 1, s.name, 2, full || depth[i + 1] !== deepest, left[i + 1], right[i + 1], FREE, s.data.length ? starts.get(s) : END, s.data.length));
      for (let i = n + 1; i < dirs * 4; i++) { const o = at(dirAt) + i * 128; put(o + 68, FREE); put(o + 72, FREE); put(o + 76, FREE); }
      return out;
    }

    // ---- jump list
    // An automatic jump list, as Windows 10 writes it: a DestList stream (version 4) with an entry for each
    // file, and for each entry a whole shortcut in a stream named with the entry's number in hexadecimal.
    // `version` may also be 1 (Windows 7 and 8, shorter entries), 3, or 6 (Windows 11), where an entry's
    // `more` is how many bytes follow its path (Windows 11 keeps a few thousand there for some files; zeros here).
    function jumpList(o) {
      const entries = (o && o.entries) || [], n = entries.length, version = (o && o.version) || 4;
      const float = (v) => { const out = new Uint8Array(4); new DataView(out.buffer).setFloat32(0, v, true); return out; };
      const parts = [bytes(n32(version), n32(n), n32(entries.filter((e) => e.pinned).length), float(n), n32(n), zeros(4), n32(n), zeros(4))];
      const streams = [{ name: "DestList", data: null }];
      let pins = 0;
      entries.forEach((e, i) => {
        const path = String(e.path || ""), machine = zeros(16), root = path.slice(0, 3);
        machine.set(plain(String(e.machine || "").slice(0, 15)));
        parts.push(bytes(n32(hash(path, 11)), n32(hash(path, 12)), guid(root, 1), guid(path, 5), guid(root, 1), guid(path, 5), machine, n32(i + 1), zeros(4), float(e.count || 1),
          fileTime(e.t), n32(e.pinned ? pins++ : 0xffffffff), version === 1 ? zeros(0) : bytes(n32(i), n32(e.count || 1), zeros(8)), n16(path.length), wide(path),
          version === 1 ? zeros(0) : bytes(n32(version === 6 ? e.more || 0 : 0), zeros(version === 6 ? e.more || 0 : 0))));
        streams.push({ name: (i + 1).toString(16), data: shortcut({ ...e, target: path }) });
      });
      streams[0].data = bytes(...parts);
      return compoundFile(streams);
    }

    // ---- scheduled task
    // The file Task Scheduler keeps for a task under Windows\System32\Tasks: XML in UTF-16 with a byte order
    // mark, in the order Windows writes it.
    function task(o) {
      o = o || {};
      const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
      const when = (t) => new Date(t * 1000).toISOString().slice(0, 19);
      const KNOWN = { SYSTEM: "S-1-5-18", "LOCAL SERVICE": "S-1-5-19", "NETWORK SERVICE": "S-1-5-20" };
      const runAs = String(o.runAs || o.author || "SYSTEM"), sid = KNOWN[runAs.toUpperCase()];
      const trigger = typeof o.trigger === "string" ? { kind: o.trigger } : o.trigger || {}, at = when(trigger.at || o.date || 1767225600);
      const repeat = trigger.every ? ["      <Repetition>", `        <Interval>PT${Math.floor(trigger.every)}M</Interval>`, "        <StopAtDurationEnd>false</StopAtDurationEnd>", "      </Repetition>"] : [];
      const on = "      <Enabled>true</Enabled>";
      const triggers = trigger.kind === "logon" ? ["    <LogonTrigger>", ...repeat, on, "    </LogonTrigger>"]
        : trigger.kind === "startup" ? ["    <BootTrigger>", ...repeat, on, "    </BootTrigger>"]
        : trigger.kind === "daily" ? ["    <CalendarTrigger>", ...repeat, `      <StartBoundary>${at}</StartBoundary>`, on, "      <ScheduleByDay>", "        <DaysInterval>1</DaysInterval>", "      </ScheduleByDay>", "    </CalendarTrigger>"]
        : trigger.kind === "once" ? ["    <TimeTrigger>", ...repeat, `      <StartBoundary>${at}</StartBoundary>`, on, "    </TimeTrigger>"] : [];
      const lines = [
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>",
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">",
        "  <RegistrationInfo>",
        ...(o.date ? [`    <Date>${when(o.date)}</Date>`] : []),
        ...(o.author ? [`    <Author>${esc(o.author)}</Author>`] : []),
        `    <URI>\\${esc(o.name || "Task")}</URI>`,
        "  </RegistrationInfo>",
        ...(triggers.length ? ["  <Triggers>", ...triggers, "  </Triggers>"] : ["  <Triggers />"]),
        "  <Principals>",
        "    <Principal id=\"Author\">",
        `      <UserId>${esc(sid || runAs)}</UserId>`,
        ...(sid ? [] : ["      <LogonType>InteractiveToken</LogonType>"]),
        `      <RunLevel>${sid ? "HighestAvailable" : "LeastPrivilege"}</RunLevel>`,
        "    </Principal>",
        "  </Principals>",
        "  <Settings>",
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
        "    <AllowHardTerminate>true</AllowHardTerminate>",
        "    <StartWhenAvailable>false</StartWhenAvailable>",
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>",
        "    <IdleSettings>",
        "      <StopOnIdleEnd>true</StopOnIdleEnd>",
        "      <RestartOnIdle>false</RestartOnIdle>",
        "    </IdleSettings>",
        "    <AllowStartOnDemand>true</AllowStartOnDemand>",
        "    <Enabled>true</Enabled>",
        `    <Hidden>${o.hidden ? "true" : "false"}</Hidden>`,
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>",
        "    <WakeToRun>false</WakeToRun>",
        "    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>",
        "    <Priority>7</Priority>",
        "  </Settings>",
        "  <Actions Context=\"Author\">",
        ...(o.handler ? ["    <ComHandler>", `      <ClassId>${esc(o.handler)}</ClassId>`, "    </ComHandler>"]
          : ["    <Exec>", `      <Command>${esc(o.command || "")}</Command>`, ...(o.args ? [`      <Arguments>${esc(o.args)}</Arguments>`] : []), "    </Exec>"]),
        "  </Actions>",
        "</Task>",
      ];
      return bytes(Uint8Array.of(0xff, 0xfe), wide(lines.join("\r\n")));
    }

    return { shortcut, jumpList, task };
  };
})(typeof window !== "undefined" ? window : globalThis);
