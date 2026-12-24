// SRUM: what each program used, hour by hour. Windows keeps it in C:\Windows\System32\sru\SRUDB.dat, an
// ESE database (the engine behind Windows Search and Active Directory, also called JET Blue). This reads
// the database itself, with nothing from Windows: first the engine's pages, trees and rows, then the SRUM
// tables in them. See README.md for the shape of a reader and of what it gives back.
//
// User Access Logging is the same kind of database, so this reads it too: a Windows Server keeps who
// reached it, from which address and how often, in C:\Windows\System32\LogFiles\Sum (Current.mdb, a
// {GUID}.mdb for each earlier year, and SystemIdentity.mdb with the names of its roles). Which of the
// two a file is, is told from its tables.
(function (root) {
  "use strict";
  function reader() {
    const u16 = (b, at) => b[at] | (b[at + 1] << 8);
    const i32 = (b, at) => b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24);
    const u32 = (b, at) => i32(b, at) >>> 0;
    const be32 = (b, at) => ((b[at] << 24) | (b[at + 1] << 16) | (b[at + 2] << 8) | b[at + 3]) >>> 0;
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    let ansi;
    try { ansi = new TextDecoder("windows-1252"); } catch (e) { ansi = new TextDecoder("latin1"); }

    // ---- packed values
    // A long column may be packed, and its first byte says how: seven bits a letter (1), the same for
    // UTF-16 text whose letters are all under 128 (2), LZ77 as in MS-XCA 2.4, "plain LZ77" (3), or, from
    // Windows 11, an LZ4 block (7). The last two say how long the value is first, in two bytes.
    function sevenBit(b, from, to, wide) {
      const bits = (to - from - 2) * 8 + (b[from] & 7) + 1, count = Math.floor(bits / 7);
      if (to - from < 2 || count < 0) return null;
      const out = new Uint8Array(wide ? count * 2 : count);
      for (let i = 0, bit = 0; i < count; i++, bit += 7) {
        const at = from + 1 + (bit >> 3), shift = bit & 7;
        out[wide ? i * 2 : i] = ((b[at] | ((at + 1 < to ? b[at + 1] : 0) << 8)) >> shift) & 127;
      }
      return out;
    }

    function lz77(b, from, to, size) {
      const out = new Uint8Array(size);
      let at = from, o = 0, flags = 0, left = 0, half = 0;
      while (o < size) {
        if (!left) {
          if (at + 4 > to) return null;
          flags = u32(b, at); at += 4; left = 32;
        }
        left--;
        if (!((flags >>> left) & 1)) {
          if (at >= to) return null;
          out[o++] = b[at++];
          continue;
        }
        if (at + 2 > to) return null;
        const pair = u16(b, at);
        at += 2;
        let count = pair & 7;
        const back = (pair >> 3) + 1;
        if (count === 7) {
          if (!half) { if (at >= to) return null; count = b[at] & 15; half = at++; }
          else { count = b[half] >> 4; half = 0; }
          if (count === 15) {
            if (at >= to) return null;
            count = b[at++];
            if (count === 255) {
              if (at + 2 > to) return null;
              count = u16(b, at); at += 2;
              if (!count) { if (at + 4 > to) return null; count = u32(b, at); at += 4; }
              if (count < 22) return null;
              count -= 22;
            }
            count += 15;
          }
          count += 7;
        }
        count += 3;
        if (back > o) return null;
        for (let k = 0; k < count && o < size; k++, o++) out[o] = out[o - back];
      }
      return out;
    }

    function lz4(b, from, to, size) {
      const out = new Uint8Array(size);
      let at = from, o = 0;
      while (at < to) {
        const token = b[at++];
        let n = token >> 4, count = (token & 15) + 4;
        if (n === 15) for (let more = 255; more === 255; n += more) { if (at >= to) return null; more = b[at++]; }
        if (at + n > to || o + n > size) return null;
        for (let k = 0; k < n; k++) out[o++] = b[at++];
        if (at >= to) break;                                 // the last run is only letters
        if (at + 2 > to) return null;
        const back = u16(b, at);
        at += 2;
        if (count === 19) for (let more = 255; more === 255; count += more) { if (at >= to) return null; more = b[at++]; }
        if (!back || back > o || o + count > size) return null;
        for (let k = 0; k < count; k++, o++) out[o] = out[o - back];
      }
      return o === size ? out : null;
    }

    function unpack(b, from, to) {
      if (to <= from) return null;
      const how = b[from] >> 3;
      if (how === 1 || how === 2) return sevenBit(b, from, to, how === 2);
      if (how === 3 && to - from >= 3) return lz77(b, from + 3, to, u16(b, from + 1));
      if (how === 7 && to - from >= 3) return lz4(b, from + 3, to, u16(b, from + 1));
      return null;
    }

    // ---- the engine
    // A file is pages of one size, 4 KB to 32 KB (2 KB in very old ones). The first two are the header and
    // its copy; page 1 is the third. Each object (a table's rows, an index, a table's long values) is a
    // B+-tree of pages. One tree, the catalog, starts at page 4 and lists every table, column and tree.
    const MAGIC = 0x89abcdef, SIZES = [4096, 8192, 16384, 32768, 2048];
    const STATES = ["", "just created", "dirty shutdown", "clean shutdown", "being converted", "forced detach"];
    const FIXED_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2, 18: 8 };
    const MOST_LONG = 64 * 1024 ** 2;

    function database(b) {
      if (!b || b.length < 668) return null;
      // The header, or its copy one page on when the first is damaged.
      let head = -1, pageSize = 0;
      if (u32(b, 4) === MAGIC && SIZES.includes(u32(b, 236))) { head = 0; pageSize = u32(b, 236); }
      else for (const size of SIZES) if (size + 240 <= b.length && u32(b, size + 4) === MAGIC && u32(b, size + 236) === size) { head = size; pageSize = size; break; }
      if (head < 0) {
        if (u32(b, 4) === MAGIC) throw new Error("This is an ESE database, but its first page and the copy of it are both damaged.");
        return null;
      }
      if (u32(b, head + 12) !== 0) return null; // 1 is a streaming file, which has no tables
      const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
      const revision = u32(b, head + 232), state = u32(b, head + 52);
      // Pages over 8 KB have a longer header, and keep a row's three flag bits in the row, not in its tag.
      const large = pageSize > 8192, top = large ? 80 : 40, mask = large ? 0x7fff : 0x1fff;
      const pages = Math.floor(b.length / pageSize) - 2;
      const lost = { pages: 0, links: 0, rows: 0, longs: 0, packed: 0 };
      const met = { sevenBit: 0, sevenBitWide: 0, lz77: 0, lz4: 0, longs: 0, wideLongs: 0, pieces: 0, pairs: 0, several: 0, usual: 0 };   // what the file turned out to use
      const WAYS = { 1: "sevenBit", 2: "sevenBitWide", 3: "lz77", 7: "lz4" };
      const opened = (from, to) => { const got = unpack(b, from, to); if (got) met[WAYS[b[from] >> 3]]++; return got; };
      let room = Math.max(MOST_LONG, b.length * 8);        // how many bytes of long values will be put together at most
      const place = (pgno) => (pgno >= 1 && pgno <= pages ? (pgno + 1) * pageSize : -1);

      // Every row of a tree, in key order: each(key, from, to) with where the row's data is. The key is
      // only put together when asked for: rows on a page leave out the start they share (tag 0 has it).
      function walk(first, each, keys) {
        const start = place(first);
        if (start < 0) { lost.pages++; return 0; }
        const tree = u32(b, start + 24), seen = new Set(), todo = [first], depth = [1], kids = [];
        let levels = 0;
        while (todo.length) {
          const pgno = todo.pop(), level = depth.pop(), at = place(pgno);
          if (seen.has(pgno)) { lost.links++; continue; }   // a page linked twice: never go round
          seen.add(pgno);
          if (at < 0 || u32(b, at + 24) !== tree || level > 40) { lost.pages++; continue; }
          const flags = u32(b, at + 36), count = Math.min(u16(b, at + 34) & 0xfff, (pageSize - top) >> 2);   // the top four bits are not part of the count
          if (flags & 0x28 || !count) continue;             // empty, or a page of the tree's space map
          if (level > levels) levels = level;
          const base = at + top, tags = at + pageSize, most = pageSize - top - count * 4, leaf = flags & 2;
          let prefix = 0, shared = 0;
          if (!(flags & 1)) {                               // not the root: tag 0 is the shared start of the keys
            shared = u16(b, tags - 4) & mask; prefix = base + (u16(b, tags - 2) & mask);
            if (prefix - base + shared > most) shared = 0;
          }
          kids.length = 0;
          for (let i = 1; i < count; i++) {
            const size = u16(b, tags - 4 * i - 4) & mask, word = u16(b, tags - 4 * i - 2);
            let p = base + (word & mask);
            const end = p + size;
            if (size < 2 || end - base > most) { lost.rows++; continue; }
            let n = u16(b, p), bits = word >> 13, common = 0;
            if (large) { bits = n >> 13; n &= 0x1fff; }
            p += 2;
            if (bits & 4) { if (p + 2 > end) { lost.rows++; continue; } common = n; n = u16(b, p); p += 2; }
            if (p + n > end || common > shared) { lost.rows++; continue; }
            if (!leaf) {
              if (end - p - n >= 4) kids.push(u32(b, end - 4)); else lost.rows++;
              continue;
            }
            if (bits & 2) continue;                         // deleted, waiting to be cleared away
            let key = null;
            if (keys) {
              key = new Uint8Array(common + n);
              for (let k = 0; k < common; k++) key[k] = b[prefix + k];
              for (let k = 0; k < n; k++) key[common + k] = b[p + k];
            }
            each(key, p + n, end);
          }
          for (let k = kids.length - 1; k >= 0; k--) { todo.push(kids[k]); depth.push(level + 1); }
        }
        return levels;
      }

      // -- the catalog: one row for each table, column, index and long-value tree. Its own columns are fixed.
      const tables = new Map(), byId = new Map(), parts = [];
      const levels = walk(4, (key, p, end) => {
        if (end - p < 30) return;
        const lastFixed = b[p], lastVar = b[p + 1], vars = p + u16(b, p + 2), count = lastVar > 127 ? lastVar - 127 : 0;
        if (lastFixed < 7 || vars < p + 30 || vars + count * 2 > end) return;
        const isNull = (id) => (b[vars - ((lastFixed + 7) >> 3) + ((id - 1) >> 3)] >> ((id - 1) & 7)) & 1;
        const data = vars + count * 2;
        const variable = (n) => {                           // the nth variable column: where it is, or null
          if (n >= count) return null;
          const to = u16(b, vars + n * 2), from = n ? u16(b, vars + n * 2 - 2) & 0x7fff : 0;
          return to & 0x8000 || data + (to & 0x7fff) > end || from > (to & 0x7fff) ? null : [data + from, data + (to & 0x7fff)];
        };
        const name = variable(0), usual = variable(3);
        parts.push({ table: i32(b, p + 4), type: u16(b, p + 8), id: i32(b, p + 10), a: i32(b, p + 14), size: i32(b, p + 18), flags: i32(b, p + 22), page: i32(b, p + 26),
          offset: lastFixed >= 9 && !isNull(9) && p + 33 <= vars ? u16(b, p + 31) : 0,
          name: name ? ansi.decode(b.subarray(name[0], name[1])) : "", usual: usual && usual[1] > usual[0] ? b.slice(usual[0], usual[1]) : null });
      }, false);
      if (!levels || !parts.length) throw new Error("This is an ESE database, but its list of tables could not be read.");
      for (const c of parts) if (c.type === 1) { const t = { name: c.name, id: c.table, root: c.a, long: 0, columns: [], levels: 0 }; byId.set(c.table, t); tables.set(c.name, t); }
      for (const c of parts) {
        const t = byId.get(c.table);
        if (!t) continue;
        if (c.type === 4) t.long = c.a;
        if (c.type === 2 && c.id > 0) t.columns.push({ id: c.id, name: c.name, type: c.a, size: c.size, flags: c.flags, page: c.page, offset: c.offset, usual: c.usual, many: !!(c.flags & 8) });
      }
      for (const t of tables.values()) {
        t.columns.sort((x, y) => x.id - y.id);
        let next = 4;                                       // a row starts with four bytes, then its fixed columns
        for (const c of t.columns) {
          if (c.id > 127) break;
          c.size = FIXED_SIZE[c.type] || Math.max(0, Math.min(c.size, 255));
          if (c.offset < 4) c.offset = next;
          next = c.offset + c.size;
        }
        t.tagged = t.columns.some((c) => c.id > 255);
      }

      // -- values
      function whole(at, signed) {
        const low = u32(b, at), high = signed ? i32(b, at + 4) : u32(b, at + 4), n = high * 4294967296 + low;
        return Number.isSafeInteger(n) ? n : signed ? BigInt.asIntN(64, (BigInt(high) << 32n) | BigInt(low)) : (BigInt(high) << 32n) | BigInt(low);
      }
      const text = (c, from, to) => (c.page === 1200 ? utf16.decode(b.subarray(from, from + ((to - from) & ~1))) : ansi.decode(b.subarray(from, to)));
      function one(c, from, to) {
        const size = to - from;
        switch (c.type) {
          case 1: return size >= 1 ? b[from] !== 0 : null;
          case 2: return size >= 1 ? b[from] : null;
          case 3: return size >= 2 ? (u16(b, from) << 16) >> 16 : null;
          case 4: return size >= 4 ? i32(b, from) : null;
          case 5: case 15: return size >= 8 ? whole(from, true) : null;
          case 6: return size >= 4 ? view.getFloat32(from, true) : null;
          case 7: case 8: return size >= 8 ? view.getFloat64(from, true) : size >= 4 ? view.getFloat32(from, true) : null;
          case 10: case 12: return text(c, from, to);
          case 14: return size >= 4 ? u32(b, from) : null;
          case 17: return size >= 2 ? u16(b, from) : null;
          case 18: return size >= 8 ? whole(from, false) : null;
          default: return b.slice(from, to);
        }
      }
      // The same for bytes that are no longer in the file's own bytes: unpacked, or put together from pieces.
      const ofBytes = (c, bytes) => (c.type === 10 || c.type === 12 ? (c.page === 1200 ? utf16.decode(bytes.subarray(0, bytes.length & ~1)) : ansi.decode(bytes)) : bytes);
      const unpacked = (c, from, to) => { const got = opened(from, to); if (!got) { lost.packed++; return null; } return ofBytes(c, got); };

      // A value too long for its row is in the table's long-value tree, in pieces. Its key there is the
      // value's number, then for each piece how far into the value it starts. Both are big-endian.
      function longs(t) {
        if (t.longs) return t.longs;
        const found = t.longs = new Map();
        const entry = (id) => found.get(id) || found.set(id, { size: -1, pieces: [] }).get(id);
        if (t.long) walk(t.long, (key, from, to) => {
          const wide = key.length >= 8 && key[0] & 0x80, id = wide ? be32(key, 0) + ":" + be32(key, 4) : key.length >= 4 ? be32(key, 0) : -1, idSize = wide ? 8 : 4;
          if (key.length === idSize) { if (to - from >= 8) entry(id).size = u32(b, from + 4); }
          else if (key.length === idSize + 4) entry(id).pieces.push(be32(key, idSize), from, to);
        }, true);
        return found;
      }
      function long(t, c, from, to) {
        const id = to - from === 4 ? u32(b, from) : to - from === 8 ? u32(b, from + 4) + ":" + u32(b, from) : -1, e = longs(t).get(id);
        // A piece is under 64 KB however it is packed, so a size far beyond its pieces is not a true one.
        if (!e || e.size < 0 || e.size > MOST_LONG || e.size > e.pieces.length / 3 * 65536 || e.size > room) { lost.longs++; return null; }
        room -= e.size; met.pieces += e.pieces.length / 3;
        if (typeof id === "number") met.longs++; else met.wideLongs++;
        const out = new Uint8Array(e.size), p = e.pieces;
        // A piece is packed by itself. It is packed when it is shorter than the part of the value it stands for.
        for (let i = 0; i < p.length; i += 3) {
          const at = p[i], size = Math.min(i + 3 < p.length ? p[i + 3] : e.size, e.size) - at, stored = p[i + 2] - p[i + 1];
          if (size <= 0 || at + size > e.size) { lost.longs++; continue; }
          if (stored === size) { out.set(b.subarray(p[i + 1], p[i + 2]), at); continue; }
          const got = opened(p[i + 1], p[i + 2]);
          if (got && got.length <= size) out.set(got, at); else lost.longs++;
        }
        return ofBytes(c, out);
      }

      // A tagged column's value starts with a byte of flags when it is anything but plain bytes.
      function tagged(t, c, from, to, flags) {
        if (flags & 0x10) {                                  // two short values: how long the first is, then both
          const n = from < to ? b[from] : 0;
          met.pairs++;
          return from + 1 + n > to ? [] : [one(c, from + 1, from + 1 + n), one(c, from + 1 + n, to)];
        }
        if (flags & 0x08) {                                  // several values: where each starts, then the values
          const first = to - from >= 2 ? u16(b, from) & 0x7fff : 0, n = first >> 1, out = [];
          if (!n || from + first > to) return out;
          met.several++;
          for (let i = 0; i < n; i++) {
            const word = u16(b, from + i * 2), s = from + (word & 0x7fff), e = i + 1 < n ? from + (u16(b, from + i * 2 + 2) & 0x7fff) : to;
            if (s > e || e > to) break;
            out.push(word & 0x8000 ? long(t, c, s, e) : flags & 0x02 && !i ? unpacked(c, s, e) : one(c, s, e));
          }
          return out;
        }
        if (flags & 0x04) return long(t, c, from, to);
        if (flags & 0x02) return unpacked(c, from, to);
        return one(c, from, to);
      }

      // One row into `out`, a value for each of the table's columns. A row is: four bytes, the fixed columns
      // and a bit each for "no value", where each variable column ends, those columns, then the tagged ones.
      let tagIds = new Uint16Array(64), tagFrom = new Int32Array(64), tagTo = new Int32Array(64), tagFlags = new Int32Array(64);
      function row(t, p, end, out) {
        const cols = t.columns, lastFixed = b[p], lastVar = b[p + 1], vars = p + u16(b, p + 2), count = lastVar > 127 ? lastVar - 127 : 0;
        const nulls = vars - ((lastFixed + 7) >> 3), data = vars + count * 2;
        if (end - p < 4 || nulls < p + 4 || data > end) return false;
        let rest = data + (count ? u16(b, data - 2) & 0x7fff : 0), found = 0;
        if (rest > end) return false;
        if (t.tagged && rest + 4 <= end) {                   // a list of (column, where it starts), then the values
          const first = u16(b, rest + 2) & (large ? 0x7fff : 0x1fff), n = first >> 2;
          if (first >= 4 && rest + first <= end) {
            if (n > tagIds.length) { tagIds = new Uint16Array(n); tagFrom = new Int32Array(n); tagTo = new Int32Array(n); tagFlags = new Int32Array(n); }
            for (let i = 0; i < n; i++) {
              const word = u16(b, rest + i * 4 + 2), at = word & (large ? 0x7fff : 0x1fff);
              const next = i + 1 < n ? u16(b, rest + i * 4 + 6) & (large ? 0x7fff : 0x1fff) : end - rest;
              if (at < first || next < at || rest + next > end) break;
              let from = rest + at, flags = 0;
              if (next > at && (large || word & 0x4000)) flags = b[from++];
              if (!large && word & 0x2000) flags = -1;       // said to have no value
              tagIds[found] = u16(b, rest + i * 4); tagFrom[found] = from; tagTo[found] = rest + next; tagFlags[found++] = flags;
            }
          }
        }
        for (let i = 0, k = 0; i < cols.length; i++) {
          const c = cols[i];
          let v;                                             // left undefined: the row does not have it
          if (c.id <= 127) {
            if (c.id <= lastFixed && c.offset + c.size <= nulls - p) v = (b[nulls + ((c.id - 1) >> 3)] >> ((c.id - 1) & 7)) & 1 ? null : one(c, p + c.offset, p + c.offset + c.size);
          } else if (c.id <= 255) {
            const n = c.id - 128;
            if (n < count) {
              const to = u16(b, vars + n * 2), from = n ? u16(b, vars + n * 2 - 2) & 0x7fff : 0;
              v = to & 0x8000 || from > (to & 0x7fff) || data + (to & 0x7fff) > end ? null : one(c, data + from, data + (to & 0x7fff));
            }
          } else {
            while (k < found && tagIds[k] < c.id) k++;
            if (k < found && tagIds[k] === c.id) v = tagFlags[k] < 0 ? null : tagFlags[k] ? tagged(t, c, tagFrom[k], tagTo[k], tagFlags[k]) : one(c, tagFrom[k], tagTo[k]);
          }
          if (v === undefined) v = c.usual ? (met.usual++, ofUsual(c)) : null;
          out[i] = c.many ? (v === null ? [] : Array.isArray(v) ? v : [v]) : v;
        }
        return true;
      }
      // What a column holds when a row sets nothing: the catalog keeps it as the bytes of a value.
      function ofUsual(c) {
        const u = c.usual;
        if (c.type === 10 || c.type === 12) return c.page === 1200 ? utf16.decode(u.subarray(0, u.length & ~1)) : ansi.decode(u);
        const size = FIXED_SIZE[c.type];
        if (!size) return u.slice();
        if (u.length < size) return null;
        const v = new DataView(u.buffer, u.byteOffset, u.byteLength);
        switch (c.type) {
          case 1: return u[0] !== 0;
          case 2: return u[0];
          case 3: return v.getInt16(0, true);
          case 4: return v.getInt32(0, true);
          case 6: return v.getFloat32(0, true);
          case 7: case 8: return v.getFloat64(0, true);
          case 14: return v.getUint32(0, true);
          case 17: return v.getUint16(0, true);
          case 5: case 15: { const n = v.getBigInt64(0, true); return Number.isSafeInteger(Number(n)) ? Number(n) : n; }
          case 18: { const n = v.getBigUint64(0, true); return Number.isSafeInteger(Number(n)) ? Number(n) : n; }
          default: return u.slice();
        }
      }

      // Every row of a table: each(values, n). `values` is used again for the next row, so copy what is kept.
      function scan(t, each) {
        const out = new Array(t.columns.length);
        let n = 0;
        t.levels = walk(t.root, (key, p, end) => { if (row(t, p, end, out)) each(out, n++); else lost.rows++; }, false);
        return n;
      }
      const find = (name) => tables.get(name) || [...tables.values()].find((t) => t.name.toLowerCase() === String(name).toLowerCase()) || null;
      // Where every row of a table is, so that any one of them can be read later without the rest. row(i) gives
      // its values, in an array that is used again for the next, or null.
      function places(t) {
        const at = [], out = new Array(t.columns.length);
        walk(t.root, (key, p, end) => { at.push(p, end); }, false);
        return { n: at.length / 2, row: (i) => (row(t, at[i * 2], at[i * 2 + 1], out) ? out : null) };
      }
      const again = () => { room = Math.max(MOST_LONG, b.length * 8); };
      return { pageSize, revision, state: STATES[state] || "not known (" + state + ")", pages, tables, lost, met, find, scan, places, again,
        rows: (t) => { const all = []; scan(t, (v) => all.push(v.slice())); return all; } };
    }

    // ---- SRUM
    const NETWORK = "{973F5D5C-1D90-4944-BE8E-24B94231A174}", APPS = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}";
    const CONNECTED = "{DD6636C4-8929-4683-974E-22C046A43763}", TIMELINE = "{5C8CF1C7-7257-4F13-B223-970EF5939312}";
    const MOST_EVENTS = 200000, WORTH_AN_EVENT = 1e6;
    const HOURLY = "SRUM writes a record about once an hour, so this is what was used in about the hour before this time, not the moment it happened.";

    const plural = (n, word) => n.toLocaleString("en-GB") + " " + word + (n === 1 ? "" : "s");
    function size(n) {
      const of = (v, unit) => (v >= 100 ? Math.round(v) : Math.round(v * 10) / 10) + " " + unit;
      return n >= 1e9 ? of(n / 1e9, "GB") : n >= 1e6 ? of(n / 1e6, "MB") : n >= 1e3 ? of(n / 1e3, "KB") : plural(n, "byte");
    }
    function lasted(seconds) {
      const s = Math.round(seconds), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
      if (h >= 48) return plural(Math.floor(h / 24), "day") + (h % 24 ? " " + (h % 24) + " h" : "");
      return h ? h + " h" + (m ? " " + m + " min" : "") : m ? m + " min" + (s % 60 && m < 10 ? " " + (s % 60) + " s" : "") : s + " s";
    }
    const stamp = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
    const sane = (t) => t > 946684800 && t < 4102444800;      // 2000 to 2100
    // A DateTime column counts days from 30 December 1899; a FILETIME counts 100 ns from 1601.
    const fromDays = (d) => (typeof d === "number" && isFinite(d) ? Math.round((d - 25569) * 86400) : 0);
    const fromFiletime = (n) => (typeof n === "number" ? Math.floor(n / 1e7) - 11644473600 : 0);
    const number = (v) => (typeof v === "bigint" ? Number(v) : typeof v === "number" && isFinite(v) ? v : 0);

    function sid(bytes) {
      if (bytes.length < 8 || bytes[0] !== 1 || bytes.length < 8 + bytes[1] * 4) return "";
      let text = "S-1-" + (bytes[2] * 2 ** 40 + bytes[3] * 2 ** 32 + be32(bytes, 4));
      for (let i = 0; i < bytes[1]; i++) text += "-" + u32(bytes, 8 + i * 4);
      return text;
    }

    // What every result says of a database that was copied while in use, and of one that is not whole.
    function unclosed(db, notes, logs) {
      if (db.state !== "clean shutdown") notes.push(`The database was not closed properly (its state is "${db.state}"), so the newest records may still be in the log files beside it${logs}, which are not read.`);
    }
    function trouble(db, notes) {
      const l = db.lost;
      if (l.pages || l.links) notes.push(`${plural(l.pages + l.links, "page")} of the database could not be followed (missing, cut off or linked wrongly), so some records may be missing.`);
      if (l.rows) notes.push(`${plural(l.rows, "row")} could not be read.`);
      if (l.longs || l.packed) notes.push(`${plural(l.longs + l.packed, "long value")} could not be read.`);
    }

    // ---- User Access Logging
    // The roles a server can have, by the number (GUID) each row gives, as the public tools list them. A
    // role that is not here may be named in SystemIdentity.mdb, which is a file of its own.
    const ROLES = {
      "10a9226f-50ee-49d8-a393-9a501d47ce04": "File Server", "4116a14d-3840-4f42-a67f-f2f9ff46eb4c": "Windows Deployment Services",
      "48eed6b2-9cdc-4358-b5a5-8dea3b2f3f6a": "DHCP Server", "7cc4b071-292c-4732-97a1-cf9a7301195d": "FAX Server",
      "7fb09bd3-7fe6-435e-8348-7d8aefb6cea3": "Print and Document Services", "910cbaf9-b612-4782-a21f-f7c75105434a": "BranchCache",
      "952285d9-edb7-4b6b-9d85-0c09e3da0bbd": "Remote Access", "b4cdd739-089c-417e-878d-855f90081be7": "Active Directory Rights Management Service",
      "bbd85b29-9dcc-4fd9-865d-3846dcba75c7": "Network Policy and Access Services", "c23f1c6a-30a8-41b6-bbf7-f266563dfcd6": "FTP Server",
      "c50fcc83-bc8d-4df5-8a3d-89d7f80f074b": "Active Directory Certificate Services", "d6256cf7-98fb-4eb4-aa18-303f1da1f770": "Web Server",
      "d8dc1c8e-ea13-49ce-9a68-c9dca8db8b33": "Windows Server Update Services", "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598": "Active Directory Domain Services",
      "bd7f7c0d-7c36-4721-afa8-0ba700e26d9e": "SQL Server Database Engine", "dde30b98-449e-4b93-84a6-ea86af0b19fe": "MSMQ",
      "1479a8c1-9808-411e-9739-2d3c5923e86a": "Remote Desktop Gateway", "90e64afa-70db-4fef-878b-7eb8c868f091": "Remote Desktop Services",
      "2414bc1b-1572-4cd9-9ca5-65166d8def3d": "SQL Server Analysis Services", "8cc0ac85-40f7-4886-9dab-021519800418": "Reporting Services",
      "4ad13311-ec3b-447e-9056-14ede9fa7052": "Active Directory Lightweight Directory Services",
    };
    const MOST_ROWS = 200, MOST_ROLES = 60, MOST_NAMES = 500000;
    const second = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
    const times = (n) => plural(n, "time");
    const hex = (n, width) => n.toString(16).padStart(width, "0");
    const words = (v) => (typeof v === "string" ? v.replace(/\0/g, "").trim() : "");
    // A GUID is written with its first three parts turned round.
    function guid(v) {
      if (!(v instanceof Uint8Array) || v.length !== 16) return "";
      let text = hex(u32(v, 0), 8) + "-" + hex(u16(v, 4), 4) + "-" + hex(u16(v, 6), 4) + "-";
      for (let i = 8; i < 16; i++) text += hex(v[i], 2) + (i === 9 ? "-" : "");
      return text;
    }
    // An address is 4 bytes, or 16 for the longer kind, which is written with its longest run of zeros
    // left out. The DNS table keeps one as text.
    function address(v) {
      if (typeof v === "string") return words(v).toLowerCase();
      if (!(v instanceof Uint8Array) || !v.length) return "";
      if (v.length === 4) return v.join(".");
      if (v.length !== 16) return v.every((c) => !c || (c > 32 && c < 127)) ? String.fromCharCode(...v.filter((c) => c)).toLowerCase() : [...v].map((c) => hex(c, 2)).join("");
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push((v[i] << 8) | v[i + 1]);
      if (parts[5] === 0xffff && parts.slice(0, 5).every((part) => !part)) return v.subarray(12).join(".");   // an address of 4 bytes in 16
      let best = -1, most = 1;
      for (let i = 0, run = 0; i < 8; i++) {
        run = parts[i] ? 0 : run + 1;
        if (run > most) { most = run; best = i - run + 1; }
      }
      const text = (list) => list.map((part) => part.toString(16)).join(":");
      return best < 0 ? text(parts) : text(parts.slice(0, best)) + "::" + text(parts.slice(best + most));
    }
    // A time here is a FILETIME, though its column says it holds days as SRUM's do: the engine does not
    // mind what the eight bytes are. The two cannot be mistaken, so both are read.
    const eight = new DataView(new ArrayBuffer(8));
    function when(v) {
      if (typeof v === "bigint") v = Number(v);
      if (typeof v !== "number" || !isFinite(v) || v <= 0) return 0;
      if (v > 20000 && v < 80000) return fromDays(v);
      if (v < 1) { eight.setFloat64(0, v, true); v = eight.getUint32(4, true) * 4294967296 + eight.getUint32(0, true); }
      const t = fromFiletime(v);
      return sane(t) ? t : 0;
    }

    function accessLog(db, where) {
      const t = { clients: db.find("CLIENTS"), dns: db.find("DNS"), used: db.find("ROLE_ACCESS"), machines: db.find("VIRTUALMACHINES"),
        names: db.find("ROLE_IDS"), system: db.find("SYSTEM_IDENTITY"), years: db.find("CHAINED_DATABASES") };
      const log = t.clients || t.used || t.dns;
      if (!log && !t.names && !t.system) return null;         // some other ESE database
      const file = (where && where.name) || (log ? "Current.mdb" : "SystemIdentity.mdb"), notes = [], machine = [], events = [], lists = [];
      const column = (table, name) => table.columns.findIndex((c) => c.name.toLowerCase() === name.toLowerCase());
      let records = 0, from = 0, to = 0;
      const span = (at) => { if (!at) return; if (!from || at < from) from = at; if (at > to) to = at; };

      // The names of the roles: the ones everybody has, and this server's own when the file has them.
      const named = new Map(Object.entries(ROLES));
      if (t.names) {
        const id = column(t.names, "RoleGuid"), name = column(t.names, "RoleName");
        if (id >= 0 && name >= 0) records += db.scan(t.names, (v) => {
          const role = guid(v[id]), text = words(v[name]);
          if (!role) return;
          if (text) named.set(role, text);
          if (machine.length < MOST_ROLES) machine.push({ label: "Server role", value: (text || "A role with no name") + " (" + role + ")", from: file + ", ROLE_IDS" });
        });
        notes.push("ROLE_IDS gives the name of each role for its number (GUID). Which roles were used, and when, is in ROLE_ACCESS in Current.mdb.");
      }
      // A role's number is the same in row after row: its words are worked out once.
      const met = [];
      const roleOf = (v) => {
        if (!(v instanceof Uint8Array) || v.length !== 16) return ["", ""];
        for (const one of met) if (one[0].every((byte, i) => byte === v[i])) return one[1];
        const id = guid(v), got = [named.get(id) || "", id];
        if (met.length < 100) met.push([v.slice(), got]);
        return got;
      };

      // The machine as it described itself. A row is added when its name or domain changes, so the newest is now.
      if (t.system) {
        const at = ["CreationTime", "SystemDNSHostName", "SystemDomainName", "OSMajor", "OSMinor", "OSBuildNumber"].map((name) => column(t.system, name)), seen = [];
        records += db.scan(t.system, (v) => seen.push({ made: at[0] >= 0 ? when(v[at[0]]) : 0, host: at[1] >= 0 ? words(v[at[1]]) : "", domain: at[2] >= 0 ? words(v[at[2]]) : "",
          version: at[3] >= 0 && at[5] >= 0 && typeof v[at[3]] === "number" ? v[at[3]] + "." + (at[4] >= 0 ? v[at[4]] : 0) + " build " + v[at[5]] : "" }));
        seen.sort((x, y) => y.made - x.made);
        const now = seen[0], said = file + ", SYSTEM_IDENTITY";
        if (now && now.host) machine.push({ label: "Computer name", value: now.host, from: said });
        if (now && now.domain) machine.push({ label: "Domain", value: now.domain, from: said });
        if (now && now.version) machine.push({ label: "Windows version", value: now.version, from: said });
        for (const old of seen.slice(1, 9)) if (old.host && old.host !== now.host) machine.push({ label: "Earlier computer name", value: old.host + (old.made ? ", recorded " + second(old.made) : ""), from: said });
      }
      if (t.years) {
        const year = column(t.years, "Year"), name = column(t.years, "FileName"), said = [];
        if (year >= 0 && name >= 0) records += db.scan(t.years, (v) => { if (words(v[name]) && said.length < 6) said.push(v[year] + " in " + words(v[name])); });
        if (said.length) notes.push("Each year has a file of its own in the same folder: " + said.join(", ") + ". Add the ones for the years you need.");
      }

      // Which name an address had, when the server is also a DNS server: the newest one for each address.
      const hosts = new Map();
      if (t.dns) {
        const a = column(t.dns, "Address"), h = column(t.dns, "HostName"), seen = column(t.dns, "LastSeen");
        if (a >= 0 && h >= 0) records += db.scan(t.dns, (v) => {
          const key = address(v[a]), name = words(v[h]), at = seen >= 0 ? when(v[seen]) : 0, was = hosts.get(key);
          if (key && name && (was ? at >= was.at : hosts.size < MOST_NAMES)) hosts.set(key, { name, at });
        });
        else records += db.scan(t.dns, () => {});
      }
      if (t.used) {
        const at = ["RoleGuid", "FirstSeen", "LastSeen"].map((name) => column(t.used, name));
        records += db.scan(t.used, (v) => {
          const [role, id] = at[0] >= 0 ? roleOf(v[at[0]]) : ["", ""], first = at[1] >= 0 ? when(v[at[1]]) : 0, last = at[2] >= 0 ? when(v[at[2]]) : 0;
          span(first); span(last);
          if (id && machine.length < MOST_ROLES) machine.push({ label: "Server role in use", value: (role || id) + (first ? ", first seen " + second(first) : "") + (last ? ", last seen " + second(last) : ""), from: file + ", ROLE_ACCESS" });
        });
      }
      if (t.machines) { const n = db.scan(t.machines, () => {}); records += n; if (n) notes.push(plural(n, "virtual machine") + " in VIRTUALMACHINES, which is not shown here."); }

      // A row is one account from one address using one role, for a year: when it first did, when it last
      // did, how many times, and how many on each day of the year (Day1 to Day366, in the row only when not 0).
      // No more than twice the rows that are kept are held at once, however many the table has.
      const rows = [], which = [];
      let dropped = 0, all = 0;
      const newest = () => {
        rows.sort((x, y) => x.t - y.t);
        if (rows.length > MOST_EVENTS) { dropped += rows.length - MOST_EVENTS; rows.splice(0, rows.length - MOST_EVENTS); }
      };
      if (t.clients) {
        const c = t.clients, at = ["RoleGuid", "TotalAccesses", "InsertDate", "LastAccess", "Address", "AuthenticatedUserName"].map((name) => column(c, name)), days = [];
        c.columns.map((col, i) => [Number((/^Day(\d{1,3})$/i.exec(col.name) || [])[1]), i]).filter((d) => d[0] >= 1 && d[0] <= 366).sort((x, y) => x[0] - y[0]).forEach((d) => days.push(d[0], d[1]));
        if (at[2] < 0 && at[3] < 0) { notes.push("The CLIENTS table does not have the columns expected, so it was not read."); records += db.scan(c, () => {}); }
        else records += db.scan(c, (v) => {
          const first = at[2] >= 0 ? when(v[at[2]]) : 0, last = at[3] >= 0 ? when(v[at[3]]) : 0, [role, id] = at[0] >= 0 ? roleOf(v[at[0]]) : ["", ""];
          if (!first && !last) return;
          const r = { t: last || first, first, user: at[5] >= 0 ? words(v[at[5]]) : "", host: at[4] >= 0 ? address(v[at[4]]) : "", role, id,
            total: at[1] >= 0 ? Math.max(0, number(v[at[1]])) : 0, on: 0, most: 0, busiest: 0, which: null };
          which.length = 0;
          for (let i = 0; i < days.length; i += 2) {
            const n = v[days[i + 1]];
            if (typeof n !== "number" || n <= 0) continue;
            r.on++;
            if (which.length < 10) which.push(days[i], n);
            if (n > r.most) { r.most = n; r.busiest = days[i]; }
          }
          if (r.on && r.on <= 5) r.which = which.slice();         // the days themselves, when they are few enough to say
          span(first); span(last);
          rows.push(r);
          all++;
          if (rows.length >= 2 * MOST_EVENTS) newest();
        });
      }
      newest();
      const nameOf = (r) => { const h = hosts.get(r.host); return h ? " (" + h.name + ")" : ""; };
      // Day 70 of the year the row began in is 11 March.
      const date = (r, n) => new Date(Date.UTC(new Date((r.first || r.t) * 1000).getUTCFullYear(), 0, n)).toISOString().slice(0, 10);
      for (const r of rows) events.push({ t: r.t, kind: "server-access", what: "Reached this server" + (r.role ? ": " + r.role : ""), who: r.user, path: "", host: r.host,
        detail: "From " + (r.host || "an address that was not recorded") + nameOf(r) + ", " + times(r.total) + (r.first ? " since " + second(r.first) : ""),
        from: file + ", CLIENTS", count: r.total, first: r.first, days: r.on, role: r.role, roleId: r.id });
      if (rows.length) {
        const shown = rows.slice(-MOST_ROWS).reverse().map((r) => {
          const text = (r.user || "No account name") + " from " + (r.host || "an address that was not recorded") + nameOf(r) + ": " + times(r.total) + (r.first ? ", first " + second(r.first) : "") + ", last " + second(r.t) + (r.role ? ", " + r.role : r.id ? ", role " + r.id : "");
          if (!r.on) return text;
          const each = [];
          for (let i = 0; r.which && i < r.which.length; i += 2) each.push(date(r, r.which[i]) + " (" + r.which[i + 1] + ")");
          return { text, note: r.which ? "Days: " + each.join(", ") : "On " + plural(r.on, "day") + ", the busiest " + date(r, r.busiest) + " (" + times(r.most) + ")" };
        });
        lists.push({ title: "Accounts and addresses that reached this server", who: "", from: file + ", CLIENTS", t: rows[rows.length - 1].t, rows: shown });
        if (all > MOST_ROWS) notes.push(`The list has the ${MOST_ROWS} that reached the server last. Left out of it: ${plural(all - MOST_ROWS, "earlier one")}.`);
      }
      if (log) notes.unshift("User Access Logging keeps one row for an account, an address and a role of the server in a year. A time here is the first or the last of many: between them there is only a count for each day.",
        "Windows writes this database about once a day, so the last day before it was copied can be missing.");
      unclosed(db, notes, "");
      if (dropped) notes.push(`${plural(dropped, "older event")} left out: only the newest ${MOST_EVENTS.toLocaleString("en-GB")} are kept.`);
      trouble(db, notes);
      return { what: log ? "User Access Logging database" : "User Access Logging database (role names)", records, from, to, notes, machine, events, programs: [], lists };
    }

    const columnOf = (t, name) => t.columns.findIndex((c) => c.name.toLowerCase() === name.toLowerCase());
    // The numbers the other tables use for a program or an account. 0: a program's path, 1: a service,
    // 2: an app from the Store, 3: an account, as the bytes of its SID.
    function namesIn(db, ids) {
      const known = new Map(), kind = columnOf(ids, "IdType"), index = columnOf(ids, "IdIndex"), blob = columnOf(ids, "IdBlob");
      const rows = kind >= 0 && index >= 0 && blob >= 0 ? db.scan(ids, (v) => {
        const raw = v[blob];
        if (!(raw instanceof Uint8Array) || typeof v[index] !== "number") return;
        const text = v[kind] === 3 ? sid(raw) : utf16.decode(raw.subarray(0, raw.length & ~1)).replace(/\0+$/, "");
        if (text) known.set(v[index], { kind: v[kind], text });
      }) : 0;
      return { known, rows };
    }
    // The connections to a network. One is counted again in each hour's record, so its records are put together.
    // null when the table does not have the columns expected.
    function connections(db, t) {
      const at = ["AutoIncId", "TimeStamp", "InterfaceLuid", "L2ProfileId", "ConnectedTime", "ConnectStartTime"].map((n) => columnOf(t, n)), links = new Map(), times = [];
      if (at.some((i) => i < 0)) return null;
      const rows = db.scan(t, (v) => {
        const t = fromDays(v[at[1]]), start = fromFiletime(number(v[at[5]])), luid = number(v[at[2]]), key = luid + ":" + v[at[3]] + ":" + (sane(start) ? start : "r" + v[at[0]]);
        if (sane(t)) times.push(t);
        let l = links.get(key);
        if (!l) links.set(key, l = { start: sane(start) ? start : 0, luid, profile: v[at[3]], seconds: 0, last: 0, rows: 0, row: v[at[0]] });
        l.rows++; l.seconds = Math.max(l.seconds, number(v[at[4]]));
        if (sane(t) && t > l.last) l.last = t;
      });
      return { rows, times, list: [...links.values()] };
    }
    // The top 16 bits of an interface's number are its type: 6 is a wired network, 71 Wi-Fi, 243 and 244 mobile broadband.
    function by(luid) {
      const type = Math.floor(luid / 2 ** 48);
      return type === 6 ? "By wire" : type === 71 ? "By Wi-Fi" : type === 243 || type === 244 ? "By mobile broadband" : type === 131 || type === 53 ? "By a VPN or virtual adapter" : "Interface type " + type;
    }

    function read(bytes, where) {
      const db = database(bytes);
      if (!db) return null;
      const ids = db.find("SruDbIdMapTable"), tables = { net: db.find(NETWORK), apps: db.find(APPS), links: db.find(CONNECTED), timeline: db.find(TIMELINE) };
      if (!ids && !tables.net && !tables.apps && !tables.links) return accessLog(db, where);
      const file = (where && where.name) || "SRUDB.dat", notes = [];
      let records = 0, from = 0, to = 0;
      const span = (t) => { if (!from || t < from) from = t; if (t > to) to = t; };
      const column = (t, name) => t.columns.findIndex((c) => c.name.toLowerCase() === name.toLowerCase());

      let known = new Map();
      if (ids) { const got = namesIn(db, ids); known = got.known; records += got.rows; }
      else notes.push("This database has no SruDbIdMapTable, so its programs and accounts are only numbers.");

      // What is known of one program under one account, added up from every table.
      const programs = new Map();
      const program = (app, user) => {
        const key = app + ":" + user;
        let g = programs.get(key);
        if (!g) programs.set(key, g = { app, user, first: 0, last: 0, sent: 0, received: 0, read: 0, written: 0, front: 0, focus: 0, rows: 0, net: 0, apps: 0, timeline: 0 });
        return g;
      };
      const seen = (g, t) => { g.rows++; if (!sane(t)) return; if (!g.first || t < g.first) g.first = t; if (t > g.last) g.last = t; span(t); };
      const nameOf = (id) => { const k = known.get(id), also = k && /^!!([^!]+)!/.exec(k.text); return also ? also[1] : k ? k.text : ""; };
      const accountOf = (id) => { const k = known.get(id); return k && k.kind === 3 ? k.text : ""; };
      const events = [];
      let dropped = 0;

      const columns = (t, names) => { const at = names.map((n) => column(t, n)); return at.every((i) => i >= 0) ? at : null; };
      if (tables.net) {
        const at = columns(tables.net, ["AutoIncId", "TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd"]);
        if (!at) notes.push("The network data usage table does not have the columns expected, so it was not read.");
        else records += db.scan(tables.net, (v) => {
          const t = fromDays(v[at[1]]), sent = Math.max(0, number(v[at[4]])), received = Math.max(0, number(v[at[5]])), g = program(v[at[2]], v[at[3]]);
          seen(g, t); g.net++; g.sent += sent; g.received += received;
          if (!sane(t) || (sent < WORTH_AN_EVENT && received < WORTH_AN_EVENT)) return;
          events.push({ t, kind: "network-use", what: "Sent " + size(sent) + ", received " + size(received), who: accountOf(v[at[3]]), path: nameOf(v[at[2]]) || "program " + v[at[2]],
            detail: (nameOf(v[at[2]]) ? "" : "SRUM gives this one a number and no name. ") + HOURLY, from: file + ", table " + NETWORK + " (network data usage), row with AutoIncId " + v[at[0]], sent, received });
        });
      }
      if (tables.apps) {
        const at = columns(tables.apps, ["TimeStamp", "AppId", "UserId", "FaceTime", "ForegroundBytesRead", "ForegroundBytesWritten", "BackgroundBytesRead", "BackgroundBytesWritten"]);
        if (!at) notes.push("The application resource usage table does not have the columns expected, so it was not read.");
        else records += db.scan(tables.apps, (v) => {
          const g = program(v[at[1]], v[at[2]]);
          seen(g, fromDays(v[at[0]])); g.apps++;
          g.front += Math.max(0, number(v[at[3]])) / 1e7;    // FaceTime counts 100 ns
          g.read += Math.max(0, number(v[at[4]])) + Math.max(0, number(v[at[6]]));
          g.written += Math.max(0, number(v[at[5]])) + Math.max(0, number(v[at[7]]));
        });
      }
      if (tables.timeline) {
        const at = columns(tables.timeline, ["TimeStamp", "AppId", "UserId", "InFocusS"]);
        if (at) records += db.scan(tables.timeline, (v) => {
          const g = program(v[at[1]], v[at[2]]);
          seen(g, fromDays(v[at[0]])); g.timeline++;
          g.focus += Math.max(0, number(v[at[3]]));
        });
      }
      if (tables.links) {
        const joined = connections(db, tables.links);
        if (!joined) notes.push("The network connectivity table does not have the columns expected, so it was not read.");
        else {
          records += joined.rows; joined.times.forEach(span);
          for (const l of joined.list) {
            const t = l.start || l.last;
            if (!t) continue;
            events.push({ t, kind: "network", what: l.start ? "Connected to a network" : "Was connected to a network", who: "", path: "",
              detail: by(l.luid) + (l.seconds ? ", connected for " + lasted(l.seconds) : "") + (l.last ? " by the record of " + stamp(l.last) : "") + ". " + plural(l.rows, "record") + ", network profile " + l.profile + ".",
              from: file + ", table " + CONNECTED + " (network connectivity), row with AutoIncId " + l.row, start: l.start, seconds: l.seconds });
          }
        }
      }
      if (!tables.net && !tables.apps) notes.push("This database has neither the network data usage table nor the application resource usage table.");

      const KINDS = { 1: "A Windows service", 2: "An app from the Store" };
      const out = [];
      for (const g of programs.values()) {
        const k = known.get(g.app);
        let path = k ? k.text : "program " + g.app;
        const facts = [], also = /^!!([^!]+)!/.exec(path);
        if (also) { facts.push({ label: "As SRUM names it", value: path }); path = also[1]; }   // "!!name.exe!date!number!": only the name was kept
        if (k && KINDS[k.kind]) facts.push({ label: "Kind", value: KINDS[k.kind] });
        if (g.sent) facts.push({ label: "Sent over the network", value: size(g.sent) });
        if (g.received) facts.push({ label: "Received", value: size(g.received) });
        if (g.written) facts.push({ label: "Written to disk", value: size(g.written) });
        if (g.read) facts.push({ label: "Read from disk", value: size(g.read) });
        if (g.front >= 1) facts.push({ label: "In the foreground", value: lasted(g.front) });
        if (g.focus >= 1) facts.push({ label: "In focus, by the app timeline", value: lasted(g.focus) });
        facts.push({ label: "Hourly records", value: plural(g.rows, "record") });
        const said = [g.net && NETWORK, g.apps && APPS, g.timeline && TIMELINE].filter(Boolean);
        out.push({ path, by: "srum", who: accountOf(g.user), first: g.first, last: g.last, count: 0, facts, sent: g.sent, received: g.received, written: g.written, read: g.read,
          from: file + ", rows with AppId " + g.app + " in " + said.join(" and ") });
      }
      out.sort((x, y) => y.sent - x.sent || y.last - x.last);

      events.sort((x, y) => x.t - y.t);
      if (events.length > MOST_EVENTS) { dropped = events.length - MOST_EVENTS; events.splice(0, dropped); }
      notes.unshift("SRUM writes its records about once an hour and when Windows shuts down. A time here is when that hour ended, not when the program ran.");
      unclosed(db, notes, " (SRU*.log)");
      if (dropped) notes.push(`${plural(dropped, "older event")} left out: only the newest ${MOST_EVENTS.toLocaleString("en-GB")} are kept.`);
      trouble(db, notes);
      return { what: "SRUM database (what each program used, hour by hour)", records, from, to, notes, events, programs: out };
    }

    // ---- opening the file: see "Opening one file" in README.md
    const MOST_ROWS_SHOWN = 1000, MOST_CELL = 300, MOST_MORE = 10000, MOST_CHOICES = 60, MOST_COLUMNS = 60;
    const short = (s, most) => (s.length > most ? s.slice(0, most - 1) + "\u2026" : s);
    const facts = (...pairs) => pairs.filter((p) => p && p[1] !== "" && p[1] !== null && p[1] !== undefined && p[1] !== false).map(([label, value]) => ({ label, value: short(String(value), MOST_MORE) }));
    // Nothing first, then numbers, then words, so a column with some of each still has an order.
    const rank = (v) => (v === null || v === undefined ? 0 : typeof v === "string" ? 2 : 1);
    const compare = (x, y) => (rank(x) - rank(y)) || (x < y ? -1 : x > y ? 1 : 0);
    // Rows that can be searched, filtered, sorted by any column and given a page at a time. `n` is how many there
    // are. A column has `show(i)`, what the cell of row i holds, and `by(i)` when it is sorted by something else.
    // `words(i)` is what is searched, `time(i)` a row's time, `more(i)` the rest of the row, `at(i)` where a click on it leads. The order by a column
    // is worked out once, and the last answer is kept, so the next page of it costs nothing. With no `first`, the
    // rows start in the order they are stored. A filter has `of(i)` and, when the rows do not say which choices
    // come first, `weigh(i)`.
    const STORED = { id: "" };
    function grid(g) {
      const orders = new Map(), choices = new Map();
      let asked = "", found = null;
      function orderBy(c) {
        if (!orders.has(c.id)) {
          const by = c === STORED ? () => 0 : c.by || ((i) => { const v = c.show(i); return typeof v === "string" ? v.toLowerCase() : v; }), keys = new Array(g.n), order = new Uint32Array(g.n);
          for (let i = 0; i < g.n; i++) { keys[i] = by(i); order[i] = i; }
          orders.set(c.id, order.sort((x, y) => compare(keys[x], keys[y]) || x - y));
        }
        return orders.get(c.id);
      }
      function options(f) {
        if (!choices.has(f.id)) {
          const all = new Map();
          for (let i = 0; i < g.n; i++) { const v = f.of(i); if (v === "") continue; let o = all.get(v); if (!o) all.set(v, o = { value: v, label: v, n: 0, weight: 0 }); o.n++; o.weight += f.weigh ? f.weigh(i) : 1; }
          const list = [...all.values()].sort((x, y) => y.weight - x.weight || compare(x.value, y.value)).slice(0, MOST_CHOICES), same = new Map();
          // A program is told by its file's name, unless two of them share it.
          if (f.name) { for (const o of list) same.set(f.name(o.value), (same.get(f.name(o.value)) || 0) + 1); for (const o of list) if (same.get(f.name(o.value)) === 1) o.label = f.name(o.value); }
          choices.set(f.id, list.map(({ value, label, n }) => ({ value, label, n })));
        }
        return choices.get(f.id);
      }
      return (ask) => {
        const picked = g.columns.find((one) => one.id === ask.sort), c = picked || g.columns.find((one) => one.id === g.first) || STORED, desc = picked ? ask.desc : c !== STORED;
        const chosen = (g.filters || []).map((f) => [f, ask.filters[f.id] || []]).filter(([, list]) => list.length), [from, to] = g.time ? [ask.filters.from, ask.filters.to].map((v) => (v && v.length && isFinite(v[0]) ? Number(v[0]) : null)) : [null, null];
        const key = JSON.stringify([c.id, desc, ask.q, from, to, chosen.map(([f, list]) => [f.id, list])]);
        if (key !== asked) {
          const order = orderBy(c), q = ask.q.toLowerCase(), sets = chosen.map(([f, list]) => [f.of, new Set(list)]), kept = new Uint32Array(g.n);
          let n = 0;
          for (let k = 0; k < g.n; k++) {
            const i = order[desc ? g.n - 1 - k : k];
            if (from !== null || to !== null) { const t = g.time(i); if (!t || (from !== null && t < from) || (to !== null && t > to)) continue; }
            if (sets.length && !sets.every(([of, set]) => set.has(of(i)))) continue;
            if (q && !g.words(i).toLowerCase().includes(q)) continue;
            kept[n++] = i;
          }
          found = kept.subarray(0, n); asked = key;
        }
        return { unit: g.unit || "rows", sort: c.id, desc, columns: g.columns.map(({ id, label, type }) => ({ id, label, type })), total: found.length, filters: (g.filters || []).map((f) => ({ id: f.id, label: f.label, options: options(f) })).filter((f) => f.options.length),
          rows: Array.from(found.subarray(ask.offset, ask.offset + ask.limit), (i) => ({ cells: g.columns.map((one) => { const v = one.show(i); return typeof v === "string" ? short(v, MOST_CELL) : v; }), more: g.more(i), ...(g.at ? { at: g.at(i) } : {}) })) };
      };
    }

    // The tables by what is in them. A GUID that is not here is shown as it is.
    const TABLES = { [NETWORK]: "Network data usage", [APPS]: "Application resource usage", [CONNECTED]: "Network connectivity", [TIMELINE]: "App timeline", "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": "Push notifications",
      "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "Energy usage", "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT": "Energy usage, long term", "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}": "Energy estimation", "{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}": "Energy, tagged",
      "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}": "Usage recorded by vfuprov", SruDbIdMapTable: "Programs and accounts, by number", SruDbCheckpointTable: "Checkpoints", CLIENTS: "Accounts and addresses (CLIENTS)", DNS: "Names of addresses (DNS)", ROLE_ACCESS: "Roles in use (ROLE_ACCESS)",
      ROLE_IDS: "Names of roles (ROLE_IDS)", SYSTEM_IDENTITY: "The machine (SYSTEM_IDENTITY)", CHAINED_DATABASES: "A file for each year (CHAINED_DATABASES)", VIRTUALMACHINES: "Virtual machines (VIRTUALMACHINES)",
      MSysObjects: "The database's own list of tables (MSysObjects)", MSysObjectsShadow: "The copy of that list (MSysObjectsShadow)", MSysObjids: "The database's numbers for its tables (MSysObjids)", MSysLocales: "Languages (MSysLocales)" };
    const ACCOUNTS = { "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE" };
    const lastPart = (path) => path.slice(path.lastIndexOf("\\") + 1) || path;
    const hourOf = "Windows writes this about once an hour, so a time here is when the hour ended, not the moment something happened.";

    function look(bytes, given) {
      const db = database(bytes);
      if (!db) return null;
      const where = given || {}, ids = db.find("SruDbIdMapTable"), net = db.find(NETWORK), apps = db.find(APPS), links = db.find(CONNECTED), timeline = db.find(TIMELINE);
      const srum = !!(ids || net || apps || links), log = !srum && (db.find("CLIENTS") || db.find("ROLE_ACCESS") || db.find("DNS") || db.find("ROLE_IDS") || db.find("SYSTEM_IDENTITY"));
      if (!srum && !log) return null;
      const file = String(where.name || (srum ? "SRUDB.dat" : "Current.mdb")), title = srum ? "SRUM database" : "User Access Logging database", views = new Map(), notes = [];
      const column = (t, name) => t.columns.findIndex((c) => c.name.toLowerCase() === name.toLowerCase());
      const columns = (t, names) => { const at = names.map((n) => column(t, n)); return at.every((i) => i >= 0) ? at : null; };
      // What a table shows in place of a number, by the column's name, and in place of the bytes of a name.
      let swap = {}, blob = () => "";
      const top = [];                                          // the ways into the file, in order: { at, name, note, t, make }

      if (srum) {
        const known = ids ? namesIn(db, ids).known : new Map(), names = new Map(), who = new Map();
        const asSaid = (id) => { const k = known.get(id); return k ? k.text : ""; };
        const nameOf = (id) => { let n = names.get(id); if (n === undefined) { const text = asSaid(id), also = /^!!([^!]+)!/.exec(text); names.set(id, n = also ? also[1] : text || "program " + id); } return n; };
        const sidOf = (id) => { const k = known.get(id); return k && k.kind === 3 ? k.text : ""; };
        const accountOf = (id) => { let n = who.get(id); if (n === undefined) { const s = sidOf(id); who.set(id, n = ACCOUNTS[s] || s || (id ? "account " + id : "No account")); } return n; };
        const kindOf = (id) => { const k = known.get(id); return k ? { 0: "A program", 1: "A Windows service", 2: "An app from the Store" }[k.kind] || "" : ""; };
        const said = (id) => { const text = asSaid(id); return text !== nameOf(id) ? text : ""; };
        const PROGRAM = (of, weigh) => ({ id: "program", label: "Program", of, weigh, name: lastPart }), ACCOUNT = (of, weigh) => ({ id: "account", label: "Account", of, weigh });
        const groups = () => { const all = new Map(); return { all, of(app, user) { const key = app + ":" + user; let g = all.get(key); if (!g) all.set(key, g = { app, user, first: 0, last: 0, rows: 0, hours: new Set(), sent: 0, received: 0, most: 0, busiest: 0, cycles: 0, front: 0, read: 0, written: 0, focus: 0, input: 0 }); return g; } }; };
        const seen = (g, t) => { g.rows++; if (!sane(t)) return; g.hours.add(t); if (!g.first || t < g.first) g.first = t; if (t > g.last) g.last = t; };
        const latest = (list) => list.reduce((t, g) => Math.max(t, g.last), 0);

        // ---- what was sent
        const netAt = net && columns(net, ["AutoIncId", "TimeStamp", "AppId", "UserId", "BytesSent", "BytesRecvd"]), H = { row: [], t: [], app: [], user: [], sent: [], received: [], luid: [], profile: [] }, sending = groups();
        if (net && !netAt) notes.push("The network data usage table does not have the columns expected. It can be read under Tables.");
        if (netAt) {
          const luid = column(net, "InterfaceLuid"), profile = column(net, "L2ProfileId");
          db.scan(net, (v) => {
            const t = fromDays(v[netAt[1]]), sent = Math.max(0, number(v[netAt[4]])), received = Math.max(0, number(v[netAt[5]])), g = sending.of(v[netAt[2]], v[netAt[3]]);
            seen(g, t); g.sent += sent; g.received += received;
            if (sent > g.most) { g.most = sent; g.busiest = t; }
            H.row.push(v[netAt[0]]); H.t.push(sane(t) ? t : 0); H.app.push(v[netAt[2]]); H.user.push(v[netAt[3]]); H.sent.push(sent); H.received.push(received); H.luid.push(luid >= 0 ? number(v[luid]) : 0); H.profile.push(profile >= 0 ? number(v[profile]) : 0);
          });
          const G = [...sending.all.values()], end = latest(G);
          top.push({ at: "sent", name: "Data sent, by program", note: plural(new Set(G.map((g) => g.app)).size, "program"), t: end, make: () => grid({ n: G.length, unit: "programs", at: (i) => "hours/" + nameOf(G[i].app), first: "sent", time: (i) => G[i].last, words: (i) => nameOf(G[i].app) + "\n" + accountOf(G[i].user) + "\n" + sidOf(G[i].user),
            columns: [{ id: "program", label: "Program", type: "path", show: (i) => nameOf(G[i].app) }, { id: "account", label: "Account", type: "text", show: (i) => accountOf(G[i].user) }, { id: "sent", label: "Sent", type: "size", show: (i) => G[i].sent }, { id: "received", label: "Received", type: "size", show: (i) => G[i].received },
              { id: "hours", label: "Hours", type: "number", show: (i) => G[i].hours.size }, { id: "first", label: "First", type: "time", show: (i) => G[i].first }, { id: "last", label: "Last", type: "time", show: (i) => G[i].last }],
            filters: [PROGRAM((i) => nameOf(G[i].app), (i) => G[i].sent), ACCOUNT((i) => accountOf(G[i].user), (i) => G[i].sent)],
            more: (i) => { const g = G[i]; return facts(["Program", nameOf(g.app)], ["As SRUM names it", said(g.app)], ["Kind", kindOf(g.app)], ["Account", accountOf(g.user)], ["Account number (SID)", sidOf(g.user)], ["Sent", size(g.sent)], ["Received", size(g.received)],
              g.most > 0 && ["Most sent in one hour", size(g.most) + (sane(g.busiest) ? ", the hour that ended " + stamp(g.busiest) : "")], ["Records", plural(g.rows, "record")], ["Read from", `${file}, table ${NETWORK}, rows with AppId ${g.app} and UserId ${g.user}`]); } }) });
          top.push({ at: "hours", name: "Data sent, hour by hour", note: plural(H.t.length, "record"), t: end, make: () => grid({ n: H.t.length, unit: "records", first: "t", time: (i) => H.t[i], words: (i) => nameOf(H.app[i]) + "\n" + accountOf(H.user[i]),
            columns: [{ id: "t", label: "Hour that ended", type: "time", show: (i) => H.t[i] }, { id: "program", label: "Program", type: "path", show: (i) => nameOf(H.app[i]) }, { id: "account", label: "Account", type: "text", show: (i) => accountOf(H.user[i]) }, { id: "sent", label: "Sent", type: "size", show: (i) => H.sent[i] },
              { id: "received", label: "Received", type: "size", show: (i) => H.received[i] }, { id: "by", label: "Network", type: "text", show: (i) => (H.luid[i] ? by(H.luid[i]) : "") }],
            filters: [PROGRAM((i) => nameOf(H.app[i]), (i) => H.sent[i]), ACCOUNT((i) => accountOf(H.user[i]), (i) => H.sent[i])],
            more: (i) => facts(["Program", nameOf(H.app[i])], ["As SRUM names it", said(H.app[i])], ["Kind", kindOf(H.app[i])], ["Account", accountOf(H.user[i])], ["Account number (SID)", sidOf(H.user[i])], ["Sent", size(H.sent[i])], ["Received", size(H.received[i])], H.profile[i] > 0 && ["Network profile", H.profile[i]],
              ["Read from", `${file}, table ${NETWORK}, row with AutoIncId ${H.row[i]}`]) }) });
        }

        // ---- the networks
        const joined = links && connections(db, links);
        if (links && !joined) notes.push("The network connectivity table does not have the columns expected. It can be read under Tables.");
        if (joined) {
          const N = joined.list;
          top.push({ at: "networks", name: "Networks joined", note: plural(N.length, "connection"), t: latest(N), make: () => grid({ n: N.length, unit: "connections", first: "start", time: (i) => N[i].start || N[i].last, words: (i) => by(N[i].luid) + "\nprofile " + N[i].profile,
            columns: [{ id: "start", label: "Joined", type: "time", show: (i) => N[i].start, by: (i) => N[i].start || N[i].last }, { id: "last", label: "Last record", type: "time", show: (i) => N[i].last }, { id: "seconds", label: "Connected for", type: "text", show: (i) => (N[i].seconds ? lasted(N[i].seconds) : ""), by: (i) => N[i].seconds },
              { id: "by", label: "How", type: "text", show: (i) => by(N[i].luid) }, { id: "profile", label: "Network profile", type: "number", show: (i) => number(N[i].profile) }, { id: "rows", label: "Records", type: "number", show: (i) => N[i].rows }],
            filters: [{ id: "by", label: "How", of: (i) => by(N[i].luid) }],
            more: (i) => facts(["Joined", N[i].start ? stamp(N[i].start) : "Not recorded"], ["Last record", N[i].last ? stamp(N[i].last) : ""], ["Connected for", N[i].seconds ? lasted(N[i].seconds) : ""], ["How", by(N[i].luid)], ["Network profile", N[i].profile + ". Its name is in the registry, under NetworkList, not in this file."],
              ["Interface number (LUID)", N[i].luid], ["Read from", `${file}, table ${CONNECTED}, row with AutoIncId ${N[i].row}`]) }) });
        }

        // ---- what used the machine
        const used = groups(), appsAt = apps && columns(apps, ["TimeStamp", "AppId", "UserId", "ForegroundCycleTime", "BackgroundCycleTime", "FaceTime", "ForegroundBytesRead", "BackgroundBytesRead", "ForegroundBytesWritten", "BackgroundBytesWritten"]);
        if (apps && !appsAt) notes.push("The application resource usage table does not have the columns expected. It can be read under Tables.");
        if (appsAt) {
          const n = (v, k) => Math.max(0, number(v[appsAt[k]]));
          db.scan(apps, (v) => { const g = used.of(v[appsAt[1]], v[appsAt[2]]); seen(g, fromDays(v[appsAt[0]])); g.cycles += n(v, 3) + n(v, 4); g.front += n(v, 5) / 1e7; g.read += n(v, 6) + n(v, 7); g.written += n(v, 8) + n(v, 9); });
          const lineAt = timeline && columns(timeline, ["AppId", "UserId", "InFocusS", "UserInputS"]);
          if (lineAt) db.scan(timeline, (v) => { const g = used.all.get(v[lineAt[0]] + ":" + v[lineAt[1]]); if (g) { g.focus += Math.max(0, number(v[lineAt[2]])); g.input += Math.max(0, number(v[lineAt[3]])); } });
          const G = [...used.all.values()], billions = (g) => Math.round(g.cycles / 1e8) / 10;
          top.push({ at: "programs", name: "Programs that used the machine", note: plural(new Set(G.map((g) => g.app)).size, "program"), t: latest(G), says: "Windows counts the processor's cycles, not seconds. A processor of 3 GHz does 3 billion cycles in a second on each of its cores.", make: () => grid({ n: G.length, unit: "programs", first: "cpu", time: (i) => G[i].last, words: (i) => nameOf(G[i].app) + "\n" + accountOf(G[i].user) + "\n" + sidOf(G[i].user),
            columns: [{ id: "program", label: "Program", type: "path", show: (i) => nameOf(G[i].app) }, { id: "account", label: "Account", type: "text", show: (i) => accountOf(G[i].user) }, { id: "cpu", label: "CPU time (billion cycles)", type: "number", show: (i) => billions(G[i]), by: (i) => G[i].cycles }, { id: "read", label: "Read from disk", type: "size", show: (i) => G[i].read },
              { id: "written", label: "Written to disk", type: "size", show: (i) => G[i].written }, { id: "front", label: "In the foreground", type: "text", show: (i) => (G[i].front >= 1 ? lasted(G[i].front) : ""), by: (i) => G[i].front }, { id: "hours", label: "Hours", type: "number", show: (i) => G[i].hours.size }, { id: "first", label: "First", type: "time", show: (i) => G[i].first }, { id: "last", label: "Last", type: "time", show: (i) => G[i].last }],
            // The programs that sent most come first here too, then the ones that used the processor most.
            filters: [PROGRAM((i) => nameOf(G[i].app), (i) => { const s = sending.all.get(G[i].app + ":" + G[i].user); return (s ? s.sent : 0) + G[i].cycles / 1e18; }), ACCOUNT((i) => accountOf(G[i].user))],
            more: (i) => { const g = G[i], s = sending.all.get(g.app + ":" + g.user); return facts(["Program", nameOf(g.app)], ["As SRUM names it", said(g.app)], ["Kind", kindOf(g.app)], ["Account", accountOf(g.user)], ["Account number (SID)", sidOf(g.user)], ["CPU time", Math.round(g.cycles).toLocaleString("en-GB") + " cycles"], ["Read from disk", size(g.read)], ["Written to disk", size(g.written)],
              g.focus > 0 && ["In focus, by the app timeline", lasted(g.focus)], g.input > 0 && ["With the keyboard or mouse in use", lasted(g.input)], s && ["Sent over the network", size(s.sent)], ["Records", plural(g.rows, "record")], ["Read from", `${file}, table ${APPS}, rows with AppId ${g.app} and UserId ${g.user}`]); } }) });
        }
        swap = { appid: { type: "path", of: (v) => (v === null || v === undefined ? "" : nameOf(v)) }, userid: { type: "text", of: (v) => (v === null || v === undefined ? "" : accountOf(v)) } };
        blob = (t, row) => (t === ids ? asSaid(row[column(ids, "IdIndex")]) : "");
        notes.push(hourOf);
      } else {
        // ---- User Access Logging
        const clients = db.find("CLIENTS"), dns = db.find("DNS"), inUse = db.find("ROLE_ACCESS"), roles = db.find("ROLE_IDS"), named = new Map(Object.entries(ROLES)), listed = [], hosts = new Map();
        const value = (v, at) => (at >= 0 ? v[at] : null);
        if (roles) { const id = column(roles, "RoleGuid"), name = column(roles, "RoleName"); db.scan(roles, (v) => { const key = guid(value(v, id)), text = words(value(v, name)); if (key && text) named.set(key, text); if (key) listed.push(key); }); }
        const D = [];
        if (dns) { const at = ["Address", "HostName", "LastSeen"].map((n) => column(dns, n)); db.scan(dns, (v) => { const d = { host: address(value(v, at[0])), name: words(value(v, at[1])), t: when(value(v, at[2])) }, was = hosts.get(d.host); D.push(d); if (d.host && d.name && (!was || d.t >= was.t)) hosts.set(d.host, d); }); }
        if (clients) {
          const at = ["RoleGuid", "TotalAccesses", "InsertDate", "LastAccess", "Address", "AuthenticatedUserName", "ClientName"].map((n) => column(clients, n)), days = clients.columns.map((c, i) => [Number((/^Day(\d{1,3})$/i.exec(c.name) || [])[1]), i]).filter((d) => d[0] >= 1 && d[0] <= 366).sort((x, y) => x[0] - y[0]), C = [], place = db.places(clients);
          for (let i = 0; i < place.n; i++) {
            const v = place.row(i);
            if (!v) continue;
            const id = guid(value(v, at[0]));
            let on = 0;
            for (const d of days) if (number(v[d[1]]) > 0) on++;
            C.push({ i, first: when(value(v, at[2])), last: when(value(v, at[3])), user: words(value(v, at[5])), client: words(value(v, at[6])), host: address(value(v, at[4])), role: named.get(id) || id, id, total: Math.max(0, number(value(v, at[1]))), on });
          }
          const nameOf = (c) => { const h = hosts.get(c.host); return h ? h.name : c.client; };
          top.push({ at: "clients", name: "Accounts and addresses that reached this server", note: plural(C.length, "row"), t: C.reduce((t, c) => Math.max(t, c.last), 0), says: "One row is one account from one address using one role of the server, for a year. Click a row for how many times on each day.",
            make: () => grid({ n: C.length, first: "last", time: (i) => C[i].last || C[i].first, words: (i) => [C[i].user, C[i].host, nameOf(C[i]), C[i].role].join("\n"),
              columns: [{ id: "last", label: "Last", type: "time", show: (i) => C[i].last }, { id: "first", label: "First", type: "time", show: (i) => C[i].first }, { id: "account", label: "Account", type: "text", show: (i) => C[i].user || "No account name" }, { id: "address", label: "Address", type: "text", show: (i) => C[i].host }, { id: "name", label: "Computer", type: "text", show: (i) => nameOf(C[i]) },
                { id: "role", label: "Role", type: "text", show: (i) => C[i].role }, { id: "times", label: "Times", type: "number", show: (i) => C[i].total }, { id: "days", label: "Days", type: "number", show: (i) => C[i].on }],
              filters: [{ id: "role", label: "Role", of: (i) => C[i].role, weigh: (i) => C[i].total }, { id: "account", label: "Account", of: (i) => C[i].user || "No account name" }],
              more: (i) => { const c = C[i], v = place.row(c.i) || [], year = new Date((c.first || c.last) * 1000).getUTCFullYear(), each = days.filter((d) => number(v[d[1]]) > 0).map((d) => `${new Date(Date.UTC(year, 0, d[0])).toISOString().slice(0, 10)}: ${number(v[d[1]]).toLocaleString("en-GB")}`);
                return facts(["Account", c.user || "No account name"], ["Address", c.host], ["Computer", nameOf(c)], ["Role", c.role], ["Role number", c.id], ["First", c.first ? second(c.first) : ""], ["Last", c.last ? second(c.last) : ""], ["Times", c.total.toLocaleString("en-GB")], (c.first || c.last) && ["On each day", each.join("\n")], ["Read from", `${file}, CLIENTS`]); } }) });
        }
        const L = [];
        if (inUse) { const at = ["RoleGuid", "FirstSeen", "LastSeen"].map((n) => column(inUse, n)); db.scan(inUse, (v) => { const id = guid(value(v, at[0])); L.push({ id, name: named.get(id) || "", first: when(value(v, at[1])), last: when(value(v, at[2])) }); }); }
        else for (const id of listed) L.push({ id, name: named.get(id) || "", first: 0, last: 0 });
        if (inUse || roles) top.push({ at: "roles", name: inUse ? "Roles in use" : "Names of roles", note: plural(L.length, "role"), t: L.reduce((t, r) => Math.max(t, r.last), 0), make: () => grid({ n: L.length, unit: "roles", first: inUse ? "last" : "", words: (i) => L[i].name + "\n" + L[i].id,
          columns: [{ id: "role", label: "Role", type: "text", show: (i) => L[i].name || "Not known" }, { id: "id", label: "Number", type: "code", show: (i) => L[i].id }, ...(inUse ? [{ id: "first", label: "First", type: "time", show: (i) => L[i].first }, { id: "last", label: "Last", type: "time", show: (i) => L[i].last }] : [])],
          more: (i) => facts(["Role", L[i].name || "Not known"], ["Role number", L[i].id], ["Read from", `${file}, ${inUse ? "ROLE_ACCESS" : "ROLE_IDS"}`]) }) });
        if (dns) top.push({ at: "names", name: "Names of addresses", note: plural(D.length, "name"), t: D.reduce((t, d) => Math.max(t, d.t), 0), make: () => grid({ n: D.length, unit: "names", first: "last", time: (i) => D[i].t, words: (i) => D[i].host + "\n" + D[i].name,
          columns: [{ id: "address", label: "Address", type: "text", show: (i) => D[i].host }, { id: "name", label: "Computer", type: "text", show: (i) => D[i].name }, { id: "last", label: "Last seen", type: "time", show: (i) => D[i].t }], more: (i) => facts(["Address", D[i].host], ["Computer", D[i].name], ["Read from", `${file}, DNS`]) }) });
        swap = { roleguid: { type: "text", of: (v) => { const id = guid(v); return named.has(id) ? named.get(id) : id; } }, address: { type: "text", of: address } };
      }

      // ---- any table, as it is stored
      const tables = [...db.tables.values()].sort((x, y) => x.name.startsWith("MSys") - y.name.startsWith("MSys") || compare(TABLES[x.name] || "~" + x.name, TABLES[y.name] || "~" + y.name)), placed = new Map();
      const placeOf = (t) => { if (!placed.has(t)) placed.set(t, db.places(t)); return placed.get(t); };
      const hexed = (v, most) => `${plural(v.length, "byte")}: ${[...v.subarray(0, most)].map((c) => hex(c, 2)).join(" ")}${v.length > most ? " \u2026" : ""}`;
      function tableView(t) {
        const place = placeOf(t), day = t.columns.map((c) => /^Day\d{1,3}$/i.test(c.name)), kinds = t.columns.map((c, k) => {
          const low = c.name.toLowerCase(), time = c.type === 8 || (c.type === 15 && /^(?:connectstarttime|eventtimestamp|starttime|endtime)$/.test(low)), other = !c.many && Object.hasOwn(swap, low) ? swap[low] : null;
          if (other) return { type: other.type, show: other.of, stored: low !== "address" };
          if (time) return { type: "time", show: when, stored: true };
          if (c.many) return { type: "text", show: (v) => (Array.isArray(v) ? v.map((one) => plain(one, 16)).join("; ") : "") };
          if (c.type === 5 || c.type === 15 ? /^(?:bytes(?:sent|recvd)|(?:fore|back)groundbytes(?:read|written))$/.test(low) : false) return { type: "size", show: number };
          if ([1, 9, 10, 11, 12, 16].includes(c.type)) return { type: "text", show: (v, row) => (v instanceof Uint8Array && blob(t, row)) || plain(v, 16, c.type), stored: t === ids };
          return { type: /^id|id$|flags$|hash$/i.test(c.name) ? "text" : "number", show: (v) => (typeof v === "number" ? v : plain(v, 16)) };   // in a damaged file it can be bytes
        });
        const shown = t.columns.map((c, k) => k).filter((k) => !day[k]).slice(0, MOST_COLUMNS), none = t.columns.map(() => null);
        let held = -1, row = none;
        const at = (i) => { if (held !== i) { row = place.row(i) || none; held = i; } return row; };
        return grid({ n: place.n, first: "", words: (i) => { const v = at(i); return shown.map((k) => (kinds[k].type === "time" ? "" : kinds[k].show(v[k], v))).join("\n"); },
          columns: shown.map((k) => ({ id: t.columns[k].name, label: t.columns[k].name, type: kinds[k].type, show: (i) => { const v = kinds[k].show(at(i)[k], at(i)); return kinds[k].type === "text" ? String(v) : v; },
            by: (i) => { const raw = at(i)[k]; return typeof raw === "number" && kinds[k].type !== "path" && !kinds[k].stored || typeof raw === "bigint" ? raw : ((v) => (typeof v === "string" ? v.toLowerCase() : v))(kinds[k].show(raw, at(i))); } })),
          more: (i) => { const v = at(i); return t.columns.flatMap((c, k) => {
            const raw = v[k], one = kinds[k];
            if (raw === null || raw === undefined || (day[k] && !number(raw))) return [];
            const text = one.type === "time" ? (one.show(raw) ? second(one.show(raw)) : "") : one.type === "size" ? one.show(raw).toLocaleString("en-GB") + " bytes" : raw instanceof Uint8Array && !one.show(raw, v) ? "" : raw instanceof Uint8Array && one.show(raw, v) === plain(raw, 16, c.type) ? plain(raw, 512, c.type) : String(one.show(raw, v));
            return facts([c.name, text], one.stored && [c.name + ", as stored", raw instanceof Uint8Array ? hexed(raw, 512) : String(raw)]);
          }); } });
      }
      const plain = (v, most, type) => (v === null || v === undefined ? "" : v === true ? "Yes" : v === false ? "No" : v instanceof Uint8Array ? (type === 16 || v.length === 16 && type === 9 && !srum ? guid(v) : v.length ? hexed(v, most) : "") : typeof v === "string" ? v.replace(/\0+$/, "") : String(v));

      if (srum) unclosed(db, notes, " (SRU*.log)"); else unclosed(db, notes, "");
      trouble(db, notes);
      const branchOf = ({ at, name, note, t }) => ({ at, name, note, t: t || 0 });
      const inTables = () => tables.map((t) => ({ at: "tables/" + t.name, name: TABLES[t.name] || t.name, note: plural(placeOf(t).n, "row"), t: 0 }));
      return { view(asking) {
        const a = asking || {}, chosen = a.filters && typeof a.filters === "object" ? a.filters : {}, filters = {};
        for (const id of Object.keys(chosen)) { const v = chosen[id]; filters[id] = (Array.isArray(v) ? v : v === null || v === undefined || v === "" ? [] : [v]).map(String); }
        const whole = (v, usual) => (Number.isFinite(Number(v)) && v !== null && v !== "" && v !== undefined ? Math.max(0, Math.floor(Number(v))) : usual);
        const ask = { q: typeof a.q === "string" ? a.q.trim() : "", filters, sort: String(a.sort || ""), desc: a.desc !== false, offset: whole(a.offset, 0), limit: Math.min(MOST_ROWS_SHOWN, whole(a.limit, 200)) }, crumbs = [{ at: "", name: title }], at = String(a.at || "");
        const make = (key, how) => { if (!views.has(key)) views.set(key, how()); return views.get(key)(ask); };
        db.again();                                            // long values are put together afresh for each question
        const way = top.find((one) => one.at === at), table = at.startsWith("tables/") && tables.find((t) => t.name === at.slice(7));
        if (way) return { title, at, crumbs: [...crumbs, { at, name: way.name }], ...make(at, way.make), notes: way.says ? [way.says] : [] };
        // The hours of one program: the same rows as all of them, with the program already chosen.
        const hours = top.find((one) => one.at === "hours"), program = at.slice(6);
        if (hours && at.startsWith("hours/")) {
          const v = views.get("hours") || views.set("hours", hours.make()).get("hours"), got = v({ ...ask, filters: { ...filters, program: [program] } });
          return { title, at, crumbs: [...crumbs, { at: "hours", name: hours.name }, { at, name: lastPart(program) }], ...got, filters: got.filters.filter((f) => f.id !== "program"), notes: [] };
        }
        if (at === "tables") return { title, at, crumbs: [...crumbs, { at, name: "Tables" }], branches: inTables(), notes: ["Each table as it is stored. The numbers of programs and accounts are shown as their names."] };
        if (table) return { title, at, crumbs: [...crumbs, { at: "tables", name: "Tables" }, { at, name: TABLES[table.name] || table.name }], ...make(at, () => tableView(table)), notes: TABLES[table.name] && !TABLES[table.name].includes(table.name) ? [`The database calls this table ${table.name}.`] : [] };
        const branches = [...top.map(branchOf), { at: "tables", name: "Tables", note: plural(tables.length, "table"), t: 0 }];
        return top.length ? { title, at: "", crumbs, branches, ...make(top[0].at, top[0].make), notes } : { title, at: "", crumbs, branches: inTables(), notes };
      } };
    }

    return { read, look, database };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).srum = reader;
})(typeof window !== "undefined" ? window : globalThis);
