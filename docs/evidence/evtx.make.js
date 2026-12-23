// Writes made-up Windows event logs (.evtx) in the real format, for the demo and the tests. Windows
// opens them: Event Viewer, wevtutil and Get-WinEvent -Path all read what this writes.
//
//   const bytes = TRAWL_MAKERS.evtx().log({
//     channel: "Security", computer: "FS01.example.test",
//     events: [
//       // t is Unix seconds. level and sid may be left out. data is the event's named values.
//       { id: 4624, t: 1773445260, provider: "Microsoft-Windows-Security-Auditing", level: 0,
//         data: { TargetUserName: "j.example", TargetDomainName: "FS01", LogonType: 10, IpAddress: "203.0.113.7" } },
//       // user: the values go in <UserData><LogFileCleared xmlns="...">, as a few events have them.
//       { id: 1102, t: 1773448860, provider: "Microsoft-Windows-Eventlog", user: "LogFileCleared",
//         xmlns: "http://manifests.microsoft.com/win/2004/08/windows/eventlog", data: { SubjectUserName: "j.example" } },
//       // A list has no names, as older programs write their events. binary may go with it.
//       { id: 400, t: 1773448900, provider: "PowerShell", sid: "S-1-5-21-1-2-3-1001", data: ["Available", "None", "\tHostApplication=powershell.exe"] },
//     ] });
//
// A value is written as text when it is a string, as a number when it is one (a fraction as a 64-bit
// float), true or false, bytes for a Uint8Array, and several texts for a list. For any other kind say
// which: { type: "hex64", value: 0x3e7 }, with type one of string, ansi, int8, uint8, int16, uint16, int32,
// uint32, int64, uint64, float, double, bool, binary, guid ("{...}"), size, filetime and systemtime (Unix
// seconds), sid ("S-1-5-..."), hex32, hex64. A list as the value writes several of that kind (Windows
// reads them all but several SIDs). null writes a value that is not there. An event may also give guid
// (its provider's), version, task, opcode, keywords, qualifiers, pid, tid and record (its number, which
// otherwise counts up from 1). An event has to fit in one 64 KB block.
//
// For anything else an event can give its own part as xml, in place of data:
//   xml: ["UserData", {}, ["Thing", { kind: "R&D" }, { type: "uint32", value: 5 }, " said", ["Inner", {}]]]
// which is [name, { attribute: piece }, ...what is inside], where a piece is text (it goes in the event's
// template, with & and the like as references), { cdata: "text" }, or a value as above, always with its
// type: { type: "string", value: "x" }. An attribute may be a list of pieces. Text may follow a value but
// not come before one: Windows reads that back in the wrong order, so it is refused. A value with
// optional: true is one Windows leaves out, with its attribute or element, when it is null. plain: true
// writes the event's own part with no template; then it can have no values.
(function (root) {
  "use strict";
  function maker() {
    const CHUNK = 65536, FULL = {};
    const TYPES = { string: 1, ansi: 2, int8: 3, uint8: 4, int16: 5, uint16: 6, int32: 7, uint32: 8, int64: 9, uint64: 10, float: 11, double: 12,
      bool: 13, binary: 14, guid: 15, size: 16, filetime: 17, systemtime: 18, sid: 19, hex32: 20, hex64: 21 };
    const CRC = new Uint32Array(256);
    for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRC[i] = c >>> 0; }
    const crc32 = (parts) => { let c = 0xffffffff; for (const part of parts) for (let i = 0; i < part.length; i++) c = CRC[(c ^ part[i]) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };

    // ---- one value as bytes
    const le = (v, n) => { const out = new Uint8Array(n); let x = BigInt.asUintN(n * 8, BigInt(v)); for (let i = 0; i < n; i++) { out[i] = Number(x & 255n); x >>= 8n; } return out; };
    const wide = (s) => { const out = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i * 2] = c & 255; out[i * 2 + 1] = c >> 8; } return out; };
    const join = (parts) => { const out = new Uint8Array(parts.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of parts) { out.set(x, p); p += x.length; } return out; };
    const ticks = (t) => BigInt(Math.floor(t)) * 10000000n + BigInt(Math.round((t - Math.floor(t)) * 1e7)) + 116444736000000000n;
    function sidBytes(text) {
      const parts = String(text).split("-").slice(1).map(Number);
      if (parts.length < 2 || parts.some(isNaN)) throw new Error("\"" + text + "\" is not a SID.");
      const out = new Uint8Array(8 + (parts.length - 2) * 4), view = new DataView(out.buffer);
      out[0] = parts[0]; out[1] = parts.length - 2;
      view.setUint16(2, Math.floor(parts[1] / 4294967296)); view.setUint32(4, parts[1] % 4294967296);
      for (let i = 2; i < parts.length; i++) view.setUint32(8 + (i - 2) * 4, parts[i], true);
      return out;
    }
    function guidBytes(text) {
      const hex = String(text).replace(/[{}-]/g, "");
      if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new Error("\"" + text + "\" is not a GUID.");
      const raw = hex.match(/../g).map((x) => parseInt(x, 16));
      return Uint8Array.from([raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], ...raw.slice(8)]);
    }
    function systemTime(t) {
      const d = new Date(t * 1000), out = new Uint8Array(16), view = new DataView(out.buffer);
      [d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDay(), d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds()].forEach((x, i) => view.setUint16(i * 2, x, true));
      return out;
    }
    function one(type, v) {
      switch (type) {
        case 1: return wide(String(v));
        case 2: return Uint8Array.from(String(v), (c) => c.charCodeAt(0) & 255);
        case 3: case 4: return le(v, 1);
        case 5: case 6: return le(v, 2);
        case 7: case 8: case 20: return le(v, 4);
        case 9: case 10: case 16: case 21: return le(v, 8);
        case 11: { const out = new Uint8Array(4); new DataView(out.buffer).setFloat32(0, v, true); return out; }
        case 12: { const out = new Uint8Array(8); new DataView(out.buffer).setFloat64(0, v, true); return out; }
        case 13: return le(v ? 1 : 0, 4);
        case 14: return Uint8Array.from(v);
        case 15: return guidBytes(v);
        case 17: return le(typeof v === "bigint" ? v : ticks(v), 8);
        case 18: return systemTime(v);
        case 19: return sidBytes(v);
        default: throw new Error("There is no kind of value numbered " + type + ".");
      }
    }
    // A value as { type, bytes }. Several texts are one after another, each with a zero after it.
    function value(v) {
      if (v === null || v === undefined) return { type: 0, kind: 1, bytes: new Uint8Array(0) };
      let type, x = v;
      if (typeof v === "string") type = 1;
      else if (typeof v === "boolean") type = 13;
      else if (typeof v === "bigint") type = v < 0n ? 9 : 10;
      else if (typeof v === "number") type = !Number.isInteger(v) ? 12 : v < -2147483648 ? 9 : v < 0 ? 7 : v > 4294967295 ? 10 : 8;
      else if (v instanceof Uint8Array) type = 14;
      else if (Array.isArray(v)) type = 1;
      else {
        type = TYPES[v.type]; x = v.value;
        if (!type) throw new Error("\"" + v.type + "\" is not a kind of value.");
        if (x === null || x === undefined) return { type: 0, kind: v.kind || type, bytes: new Uint8Array(0) };
      }
      if (!Array.isArray(x)) return { type, bytes: one(type, x) };
      return { type: type | 0x80, bytes: join(x.map((item) => (type === 1 ? join([wide(String(item)), new Uint8Array(2)]) : type === 2 ? join([one(2, item), new Uint8Array(1)]) : one(type, item)))) };
    }

    function log(spec) {
      const events = spec.events || [], channel = spec.channel || "Application", computer = spec.computer || "PC01";
      const chunks = [];
      let b, view, p, names, templates, firstNumber, lastNumber, lastAt, next = 1, bare = false;

      const room = (n) => { if (p + n > CHUNK) throw FULL; };
      const u8 = (v) => { room(1); b[p++] = v; };
      const u16 = (v) => { room(2); view.setUint16(p, v, true); p += 2; };
      const u32 = (v) => { room(4); view.setUint32(p, v >>> 0, true); p += 4; };
      const bytes = (x) => { room(x.length); b.set(x, p); p += x.length; };
      const fragmentStart = () => bytes([0x0f, 1, 1, 0]);

      function newChunk() {
        b = new Uint8Array(CHUNK); view = new DataView(b.buffer); p = 512;
        names = new Map(); templates = new Map(); firstNumber = 0; lastNumber = 0; lastAt = 0;
      }
      // The block's header: which events it holds, where they end, and a checksum of the events and of itself.
      function closeChunk() {
        b.set([0x45, 0x6c, 0x66, 0x43, 0x68, 0x6e, 0x6b, 0]); // "ElfChnk"
        const first = firstNumber || next, last = firstNumber ? lastNumber : next - 1;
        b.set(le(first, 8), 8); b.set(le(last, 8), 16); b.set(le(first, 8), 24); b.set(le(last, 8), 32);
        view.setUint32(40, 128, true); view.setUint32(44, lastAt || 512, true); view.setUint32(48, p, true);
        view.setUint32(52, crc32([b.subarray(512, p)]), true);
        view.setUint32(120, 1, true);
        view.setUint32(124, crc32([b.subarray(0, 120), b.subarray(128, 512)]), true);
        chunks.push(b);
      }

      // A name is written out where the block first uses it and pointed to after that. The block's header has
      // 64 lists of them by hash, newest first.
      function name(s) {
        const known = names.get(s);
        if (known !== undefined) return u32(known);
        let hash = 0;
        for (let i = 0; i < s.length; i++) hash = (Math.imul(hash, 65599) + s.charCodeAt(i)) >>> 0;
        const at = p + 4, list = 128 + (hash % 64) * 4;
        u32(at); u32(view.getUint32(list, true)); u16(hash & 0xffff); u16(s.length); bytes(wide(s)); u16(0);
        view.setUint32(list, at, true);
        names.set(s, at);
      }
      const text = (s, more) => { u8(more ? 0x45 : 0x05); u8(1); u16(s.length); bytes(wide(s)); };
      const sub = (index, type, optional, more) => { u8((optional ? 0x0e : 0x0d) | (more ? 0x40 : 0)); u16(index); u8(type); };
      // <name attributes>content</name>. dep is the number of the value the element is left out without, or -1.
      // Only an element in a template says so: outside one (bare) Windows expects the two bytes not to be there.
      function element(tag, dep, attrs, content) {
        u8(attrs.length ? 0x41 : 0x01);
        if (!bare) u16(dep < 0 ? 0xffff : dep);
        const sizeAt = p;
        u32(0); name(tag);
        if (attrs.length) {
          const listAt = p;
          u32(0);
          attrs.forEach(([attr, write], i) => { u8(i < attrs.length - 1 ? 0x46 : 0x06); name(attr); write(); });
          view.setUint32(listAt, p - listAt - 4, true);
        }
        if (content) { u8(0x02); content(); u8(0x04); } else u8(0x03);
        view.setUint32(sizeAt, p - sizeAt - 4, true);
      }
      // "Use this template with these values". The template is written out the first time the block uses it.
      function instance(key, define, values) {
        let known = templates.get(key);
        u8(0x0c); u8(1);
        if (known) { u32(known.id); u32(known.at); }
        else {
          const id = new Uint8Array(16);
          for (let seed = 0; seed < 4; seed++) { let h = 0x811c9dc5 ^ (seed * 0x9e3779b1); for (let i = 0; i < key.length; i++) h = Math.imul(h ^ key.charCodeAt(i), 0x01000193); id.set(le(h >>> 0, 4), seed * 4); }
          known = { id: new DataView(id.buffer).getUint32(0, true), at: p + 8 };
          const list = 384 + (known.id % 32) * 4;
          u32(known.id); u32(known.at); u32(view.getUint32(list, true)); bytes(id);
          view.setUint32(list, known.at, true);
          const sizeAt = p;
          u32(0); fragmentStart(); define(); u8(0);
          view.setUint32(sizeAt, p - sizeAt - 4, true);
          templates.set(key, known);
        }
        u32(values.length);
        const sizes = p;
        for (const v of values) { u16(v.write ? 0 : v.bytes.length); u8(v.type); u8(0); }
        values.forEach((v, i) => {
          if (!v.write) return bytes(v.bytes);
          const from = p;
          v.write();
          if (p - from > 65535) throw FULL;
          view.setUint16(sizes + i * 4, p - from, true);
        });
      }

      // Text that is part of a template: & < > " ' as references by name, a tab or a line end by number.
      const NAMED = { "&": "amp", "<": "lt", ">": "gt", "\"": "quot", "'": "apos" };
      const literal = (s) => (String(s).match(/[&<>"']|[\t\r\n]|[^&<>"'\t\r\n]+/g) || [""]).map((run) => (more) => {
        if (NAMED[run]) { u8(more ? 0x49 : 0x09); name(NAMED[run]); } else if (/^[\t\r\n]$/.test(run)) { u8(more ? 0x48 : 0x08); u16(run.charCodeAt(0)); } else text(run, more);
      });
      // An element of the event's own part, [name, { attribute: piece }, ...inside], as its place in the
      // template's name (key) and a function that writes it. The values it uses are added to values.
      function plan(node, values) {
        const [tag, attrs, ...inside] = node;
        const piece = (v) => {
          if (typeof v === "string") return { key: "t" + JSON.stringify(v), tokens: literal(v), on: -1 };
          if (v && v.cdata !== undefined) return { key: "c" + JSON.stringify(v.cdata), tokens: [(more) => { u8(more ? 0x47 : 0x07); u16(v.cdata.length); bytes(wide(v.cdata)); }], on: -1 };
          const made = value(v), i = values.push(made) - 1, optional = !!(v && v.optional), kind = made.type || made.kind;
          return { key: "s" + kind + (optional ? "?" : ""), tokens: [(more) => sub(i, kind, optional, more)], on: optional ? i : -1, value: true };
        };
        const tokens = (pieces) => pieces.flatMap((x) => (x.tokens ? x.tokens.map((write) => ({ write, text: true })) : [{ write: x.write, text: false }]));
        const all = (list) => () => list.forEach((token, i) => token.write(token.text && i < list.length - 1 && list[i + 1].text)); // a token says whether more text follows it
        const attributes = Object.keys(attrs || {}).map((k) => [k, [].concat(attrs[k]).map(piece)]);
        const kids = inside.map((x) => (Array.isArray(x) ? plan(x, values) : piece(x)));
        // Windows reads text before a value in the same place back in the wrong order, and never writes it.
        for (const list of [kids, ...attributes.map((a) => a[1])]) if (list.some((x, i) => x.value && list.slice(0, i).some((y) => y.tokens && !y.value))) throw new Error("In <" + tag + "> text comes before a value. Put the value first, or the text in a value.");
        const dep = kids.length === 1 && kids[0].tokens ? kids[0].on : -1; // as Windows does: an element that is only a value that may be missing depends on it
        return { key: "<" + tag + attributes.map(([k, list]) => " " + k + "=" + list.map((x) => x.key).join("+")).join("") + ">" + kids.map((x) => x.key).join("") + "</>",
          write: () => element(tag, dep, attributes.map(([k, list]) => [k, all(tokens(list))]), kids.length ? all(tokens(kids)) : null) };
      }
      // The event's own part: <EventData><Data Name="x">, <UserData><wrapper><x>, or <Data> and <Binary> with no names.
      function own(ev) {
        const data = ev.data || {}, held = (v) => (typeof v === "string" || Array.isArray(v) ? { type: "string", value: v } : v);
        if (ev.xml) return ev.xml;
        if (Array.isArray(data)) {
          return ["EventData", {}, ["Data", {}, { type: "string", value: data.length ? data.map(String) : null, kind: 0x81, optional: true }],
            ["Binary", {}, { type: "binary", value: ev.binary ? Uint8Array.from(ev.binary) : null, optional: true }]];
        }
        if (!ev.user) return ["EventData", {}, ...Object.keys(data).map((k) => ["Data", { Name: k }, held(data[k])])];
        return ["UserData", {}, [ev.user, ev.xmlns ? { xmlns: ev.xmlns } : {}, ...Object.keys(data).map((k) => [k, {}, held(data[k])])]];
      }
      // The same lay-out Windows uses: every event's System part from one template, with the event's own values as XML inside a value.
      function system() {
        const opt = (i, type) => () => sub(i, type, true), plain = (tag, i, type) => element(tag, i, [], opt(i, type));
        element("Event", 17, [["xmlns", () => text("http://schemas.microsoft.com/win/2004/08/events/event")]], () => {
          element("System", -1, [], () => {
            element("Provider", -1, [["Name", opt(14, 1)], ["Guid", opt(15, 15)]], null);
            element("EventID", 3, [["Qualifiers", opt(4, 6)]], opt(3, 6));
            plain("Version", 11, 4); plain("Level", 0, 4); plain("Task", 2, 6); plain("Opcode", 1, 4); plain("Keywords", 5, 21);
            element("TimeCreated", -1, [["SystemTime", opt(6, 17)]], null);
            plain("EventRecordID", 10, 10);
            element("Correlation", -1, [["ActivityID", opt(7, 15)], ["RelatedActivityID", opt(13, 15)]], null);
            element("Execution", -1, [["ProcessID", opt(8, 8)], ["ThreadID", opt(9, 8)]], null);
            plain("Channel", 16, 1);
            element("Computer", -1, [], () => text(computer));
            element("Security", -1, [["UserID", opt(12, 19)]], null);
          });
          sub(17, 0x21, true);
        });
      }
      // One event: "**", its length, its number, when it was written, binary XML, zeros to a multiple of 8, its length again.
      function record(ev, number) {
        const start = p, values = [], part = plan(own(ev), values), as = (type, v) => ({ type, bytes: one(type, v) }), none = value(null);
        if (ev.plain && values.length) throw new Error("An event's own part with no template cannot have values.");
        bare = false;
        bytes([0x2a, 0x2a, 0, 0]); u32(0); bytes(le(number, 8)); bytes(le(ticks(ev.t), 8));
        fragmentStart();
        instance("system\n" + computer, system, [
          as(4, ev.level === undefined ? 4 : ev.level), as(4, ev.opcode || 0), as(6, ev.task || 0), as(6, ev.id), ev.qualifiers === undefined ? none : as(6, ev.qualifiers),
          as(21, ev.keywords === undefined ? 0x8000000000000000n : ev.keywords), as(17, ev.t), none, as(8, ev.pid === undefined ? 4 : ev.pid), as(8, ev.tid === undefined ? 8 : ev.tid),
          as(10, number), as(4, ev.version || 0), ev.sid ? as(19, ev.sid) : none, none, as(1, ev.provider || ""), ev.guid ? as(15, ev.guid) : none, as(1, ev.channel || channel),
          { type: 0x21, write: () => { fragmentStart(); bare = !!ev.plain; if (bare) part.write(); else instance(part.key, part.write, values); bare = false; u8(0); } }]);
        u8(0);
        while ((p - start + 4) % 8) u8(0);
        u32(p - start + 4);
        view.setUint32(start + 4, p - start, true);
        if (!firstNumber) firstNumber = number;
        lastNumber = number; lastAt = start;
      }

      newChunk();
      for (const ev of events) {
        const number = ev.record === undefined ? next : ev.record;
        for (let tries = 0; ; tries++) {
          const start = p, kept = [new Map(names), new Map(templates), b.slice(128, 512)];
          try { record(ev, number); break; } catch (e) {
            if (e !== FULL) throw e;
            if (tries || start === 512) throw new Error("Event " + ev.id + " is too large for an event log: an event has to fit in 64 KB.");
            // No room left in this block: take the event back out and start the next block with it.
            b.fill(0, start); b.set(kept[2], 128); p = start; names = kept[0]; templates = kept[1];
            closeChunk(); newChunk();
          }
        }
        next = number + 1;
      }
      closeChunk();

      // The file's header: 4,096 bytes, of which the first 120 have a checksum.
      const head = new Uint8Array(4096), hv = new DataView(head.buffer);
      head.set([0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0]); // "ElfFile"
      head.set(le(chunks.length - 1, 8), 16); head.set(le(next, 8), 24);
      hv.setUint32(32, 128, true); hv.setUint16(36, 1, true); hv.setUint16(38, 3, true); hv.setUint16(40, 4096, true); hv.setUint16(42, chunks.length, true);
      hv.setUint32(124, crc32([head.subarray(0, 120)]), true);
      return join([head, ...chunks]);
    }

    return { log };
  }
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).evtx = maker;
})(typeof window !== "undefined" ? window : globalThis);
