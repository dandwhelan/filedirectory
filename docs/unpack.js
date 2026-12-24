// Opens what the browser cannot by itself: Deflate64, the compression Windows and KAPE use in large zips, and tar,
// which is what a UAC collection of a Linux machine is. docs/app.js puts this into the worker as text, ahead of
// JEB_WORKER, as TRAWL_OPEN, so it is one function with all it needs.
//   inflate64(next, size)   ``next`` gives the packed bytes, a chunk at a time and then null. Returns the same kind of
//                           function for the unpacked bytes.
//   isTar(head)             whether the first 512 bytes are a tar's first header
//   untar(next, want, most) reads a tar once, from start to end, and keeps the files ``want(name, size)`` asks for
//   toBlob(next)            everything ``next`` gives, as a Blob, which the browser can keep on disk
//   cannotOpen(head)        what to say about an archive of a kind that is not opened here, or ""
//   bodyRow(line)           one line of a bodyfile, the file list inside a UAC collection, or null. The server reads
//                           these too: backend/readers.py has the same rules, so change both.
// An archive is not to be trusted: every length in it is checked before it is used, and ``most`` caps what is kept.
(function (root) {
  "use strict";
  function unpack() {
    const damaged = () => new Error("The compressed file is damaged or cut short.");

    // ---------------------------------------------------------------- Deflate64
    // Deflate with a 64 KB window, two more distance codes, and a last length code that has 16 extra bits.
    const WINDOW = 65536, CHUNK = 262144, LONGEST = 65538, FAST = 10;
    const LEN_BASE = new Uint16Array([3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3]);
    const LEN_EXTRA = new Uint8Array([0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16]);
    const DIST_BASE = new Uint16Array(32), DIST_EXTRA = new Uint8Array(32);
    for (let i = 0, base = 1; i < 32; i++) {
      DIST_EXTRA[i] = i < 4 ? 0 : (i >> 1) - 1;
      DIST_BASE[i] = base;
      base += 1 << DIST_EXTRA[i];
    }
    const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    // A code's symbols: ``fast`` is looked up with the next 10 bits (symbol and length together), and the few codes
    // longer than that are found a bit at a time from ``count`` and ``symbol``.
    function huffman(lengths) {
      const count = new Uint16Array(16), at = new Uint16Array(16), code = new Uint16Array(16);
      for (const n of lengths) count[n]++;
      count[0] = 0;
      let left = 1;
      for (let n = 1; n < 16; n++) {
        left = left * 2 - count[n];
        if (left < 0) throw damaged();
        at[n] = at[n - 1] + count[n - 1];
        code[n] = (code[n - 1] + count[n - 1]) << 1;
      }
      const symbol = new Uint16Array(lengths.length), fast = new Uint16Array(1 << FAST);
      for (let s = 0; s < lengths.length; s++) {
        const n = lengths[s];
        if (!n) continue;
        symbol[at[n]++] = s;
        let c = code[n]++, back = 0;
        if (n > FAST) continue;
        for (let i = 0; i < n; i++) { back = back << 1 | c & 1; c >>= 1; }
        for (let k = back; k < 1 << FAST; k += 1 << n) fast[k] = s << 4 | n;
      }
      return { count, symbol, fast };
    }

    const plain = new Uint8Array(288).fill(8, 0, 144).fill(9, 144, 256).fill(7, 256, 280).fill(8, 280, 288);
    const FIXED = [huffman(plain), huffman(new Uint8Array(32).fill(5))];

    const HEADER = 0, STORED = 1, CODES = 2, DONE = 3;
    // The most a block's header can take is under 600 bytes, and one length and distance under 8.
    const HEAD_ROOM = 1024, CODE_ROOM = 16;

    function inflate64(next, size) {
      let input = new Uint8Array(0), ip = 0, end = 0, ended = false; // packed bytes in hand
      let hold = 0, bits = 0;                                        // bits taken from them and not used yet
      let mode = HEADER, last = false, stored = 0, lit = null, dist = null;
      const out = new Uint8Array(WINDOW + CHUNK + LONGEST);
      let op = WINDOW, floor = WINDOW, made = 0;                     // floor is the oldest byte there is

      // At least 25 bits. Past the end these are zeros, which overrun() then finds.
      const fill = () => { while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; } };
      const overrun = () => ended && ip - (bits >> 3) > end;
      const take = (n) => { if (bits < n) fill(); const v = hold & ((1 << n) - 1); hold >>>= n; bits -= n; return v; };
      function slow(h) {
        let code = 0, first = 0, index = 0;
        for (let n = 1; n < 16; n++) {
          code |= take(1);
          const count = h.count[n];
          if (code - count < first) return h.symbol[index + code - first];
          index += count;
          first = (first + count) << 1;
          code <<= 1;
        }
        throw damaged();
      }
      function symbolOf(h) {
        if (bits < 15) fill();
        const e = h.fast[hold & (1 << FAST) - 1];
        if (!e) return slow(h);
        hold >>>= e & 15; bits -= e & 15;
        return e >> 4;
      }

      function header() {
        last = take(1) === 1;
        const type = take(2);
        if (type === 0) {
          // The rest of this byte is unused, and whole bytes already taken go back.
          ip -= bits >> 3;
          hold = bits = 0;
          if (ended && ip + 4 > end) throw damaged();
          stored = input[ip] | input[ip + 1] << 8;
          if ((stored ^ 0xffff) !== (input[ip + 2] | input[ip + 3] << 8)) throw damaged();
          ip += 4;
          mode = STORED;
        } else if (type === 1) {
          [lit, dist] = FIXED;
          mode = CODES;
        } else if (type === 2) {
          const lits = take(5) + 257, dists = take(5) + 1, n = take(4) + 4;
          if (lits > 286) throw damaged();
          const small = new Uint8Array(19), lengths = new Uint8Array(lits + dists);
          for (let i = 0; i < n; i++) small[ORDER[i]] = take(3);
          const h = huffman(small);
          for (let i = 0; i < lengths.length;) {
            const s = symbolOf(h);
            if (s < 16) { lengths[i++] = s; continue; }
            if (s === 16 && !i) throw damaged();
            const value = s === 16 ? lengths[i - 1] : 0;
            const times = s === 16 ? 3 + take(2) : s === 17 ? 3 + take(3) : 11 + take(7);
            if (i + times > lengths.length) throw damaged();
            lengths.fill(value, i, i += times);
          }
          if (!lengths[256]) throw damaged(); // a block with no end
          lit = huffman(lengths.subarray(0, lits));
          dist = huffman(lengths.subarray(lits));
          mode = CODES;
        } else throw damaged();
      }

      function codes(limit) {
        const fast = lit.fast, far = dist.fast, mask = (1 << FAST) - 1;
        while (op < limit && (ended || end - ip >= CODE_ROOM)) {
          while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; }
          let e = fast[hold & mask], s;
          if (e) { hold >>>= e & 15; bits -= e & 15; s = e >> 4; }
          else s = slow(lit);
          if (s < 256) { out[op++] = s; if (ended && overrun()) throw damaged(); continue; }
          if (s === 256) { mode = last ? DONE : HEADER; return; }
          s -= 257;
          if (s > 28) throw damaged();
          let len = LEN_BASE[s] + (LEN_EXTRA[s] ? take(LEN_EXTRA[s]) : 0);
          while (bits <= 24) { hold |= input[ip++] << bits; bits += 8; }
          e = far[hold & mask];
          if (e) { hold >>>= e & 15; bits -= e & 15; s = e >> 4; }
          else s = slow(dist);
          if (s > 31) throw damaged();
          const back = DIST_BASE[s] + (DIST_EXTRA[s] ? take(DIST_EXTRA[s]) : 0);
          let from = op - back;
          if (from < floor || (ended && overrun())) throw damaged();
          if (len > 32 && back >= len) { out.copyWithin(op, from, from + len); op += len; }
          else while (len--) out[op++] = out[from++];
        }
      }

      function run(limit) {
        while (op < limit && mode !== DONE) {
          const have = end - ip;
          if (mode === HEADER) {
            if (!ended && have < HEAD_ROOM) return;
            header();
            if (overrun()) throw damaged();
          } else if (mode === STORED) {
            const n = Math.min(stored, have, limit - op);
            if (n <= 0 && stored) { if (ended) throw damaged(); return; }
            out.set(input.subarray(ip, ip + n), op);
            ip += n; op += n; stored -= n;
            if (!stored) mode = last ? DONE : HEADER;
          } else {
            if (!ended && have < CODE_ROOM) return;
            codes(limit);
            if (overrun()) throw damaged();
          }
        }
      }

      return async () => {
        const limit = WINDOW + CHUNK;
        while (op < limit && mode !== DONE) {
          while (!ended && end - ip < HEAD_ROOM) {
            // Whole bytes taken as bits go back first: a stored block starts by handing them back, and they
            // would be in the buffer before this one.
            ip -= bits >> 3;
            bits &= 7;
            hold &= (1 << bits) - 1;
            const chunk = await next();
            if (!chunk) { ended = true; break; }
            const left = input.subarray(ip, end), joined = new Uint8Array(left.length + chunk.length);
            joined.set(left);
            joined.set(chunk, left.length);
            input = joined; ip = 0; end = joined.length;
          }
          run(limit);
        }
        const n = op - WINDOW;
        made += n;
        if (made > size || (mode === DONE && made !== size)) throw damaged();
        if (!n) return null;
        const chunk = out.slice(WINDOW, op);
        floor = Math.max(0, floor - n);
        out.copyWithin(0, op - WINDOW, op);
        op = WINDOW;
        return chunk;
      };
    }

    // ---------------------------------------------------------------- tar
    const BLOCK = 512, MOST_FILES = 2e6, MOST_NAME = 1024 * 1024;
    const utf8 = new TextDecoder();
    const text = (b, at, n) => { let e = at; while (e < at + n && b[e]) e++; return utf8.decode(b.subarray(at, e)); };
    // Octal in text, or for a number too large for that, binary with the top bit of the first byte set.
    function number(b, at, n) {
      if (b[at] & 0x80) {
        if (b[at] & 0x40) return -1; // below zero
        let v = b[at] & 0x3f;
        for (let i = 1; i < n; i++) v = v * 256 + b[at + i];
        return v;
      }
      const s = text(b, at, n).trim();
      return s === "" ? 0 : /^[0-7]+$/.test(s) ? parseInt(s, 8) : -1;
    }
    const empty = (b) => b.every((x) => !x);
    // A header holds the sum of its own bytes, with the sum itself counted as spaces.
    function isTar(b) {
      if (b.length < BLOCK || empty(b.subarray(0, BLOCK))) return false;
      let sum = 256;
      for (let i = 0; i < BLOCK; i++) if (i < 148 || i >= 156) sum += b[i];
      return number(b, 148, 8) === sum;
    }
    // The records of a pax header: "<length> <name>=<value>\n", the length counting the whole record in bytes.
    function pax(b) {
      const got = {};
      for (let at = 0; at < b.length;) {
        let space = at;
        while (space < b.length && b[space] !== 32) space++;
        const n = Number(utf8.decode(b.subarray(at, space)));
        if (!Number.isInteger(n) || n < 5 || at + n > b.length) break;
        const line = utf8.decode(b.subarray(space + 1, at + n - 1)), eq = line.indexOf("=");
        if (eq > 0) got[line.slice(0, eq)] = line.slice(eq + 1);
        at += n;
      }
      return got;
    }
    const stamp = (s) => (s > 0 && s < 4102444800 ? new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ") : "");

    // Returns { files, blob, short, why }. A file is { name, size, when, at, from }: ``at`` is its place in the blob, or -1
    // when it was not kept, and ``from`` its place in the tar. ``short`` is true when the archive stops before its end:
    // what came before that is good, and ``why`` is what the reading of it said, if it said anything.
    // A name written twice is the later one, as tar itself has it.
    async function untar(next, want, most) {
      const files = new Map();
      let chunk = new Uint8Array(0), at = 0, short = false, why = "", held = 0, passed = 0;
      const some = async (n) => { // up to n bytes, or null at the end
        while (at === chunk.length) {
          let got = null;
          try { got = await next(); } catch (e) { short = true; why = e.message; }
          if (!got) return null;
          chunk = got; at = 0;
        }
        const part = chunk.subarray(at, at + n);
        at += part.length;
        passed += part.length;
        return part;
      };
      // All n bytes, or null. ``mayEnd`` is for a header: a tar may simply stop after its last file.
      const exact = async (n, mayEnd) => {
        const whole = new Uint8Array(n);
        for (let have = 0; have < n;) {
          const part = await some(n - have);
          if (!part) { if (have || !mayEnd) short = true; return null; }
          whole.set(part, have);
          have += part.length;
        }
        return whole;
      };
      const skip = async (n) => {
        while (n > 0) { const part = await some(n); if (!part) { short = true; return false; } n -= part.length; }
        return true;
      };
      const padding = (n) => (BLOCK - n % BLOCK) % BLOCK;

      async function* kept() {
        let longName = "", longLink = "", extra = {}, blank = false;
        for (;;) {
          const b = await exact(BLOCK, true);
          if (!b) return;
          if (empty(b)) { if (blank) return; blank = true; continue; } // two empty blocks end it
          blank = false;
          if (!isTar(b)) { short = true; return; }
          const type = String.fromCharCode(b[156] || 48), ustar = text(b, 257, 6) === "ustar";
          let size = number(b, 124, 12);
          if (extra.size !== undefined && "07".includes(type)) size = Number(extra.size);
          if (!Number.isSafeInteger(size) || size < 0) { short = true; return; }
          if ("LKxg".includes(type)) {
            if (size > MOST_NAME) { short = true; return; }
            const body = await exact(size);
            if (!body || !(await skip(padding(size)))) return;
            if (type === "L") longName = text(body, 0, size);
            else if (type === "K") longLink = text(body, 0, size);
            else if (type === "x") extra = pax(body);
            continue;
          }
          const prefix = ustar ? text(b, 345, 155) : "";
          const holes = type === "S" || Object.keys(extra).some((k) => k.startsWith("GNU.sparse."));
          const name = extra["GNU.sparse.name"] || extra.path || longName || (prefix ? prefix + "/" : "") + text(b, 0, 100);
          const link = extra.linkpath || longLink || text(b, 157, 100);
          const when = stamp(extra.mtime !== undefined ? Number(extra.mtime) : number(b, 136, 12));
          const whole = Number(extra["GNU.sparse.realsize"] || extra["GNU.sparse.size"] || number(b, 483, 12));
          longName = longLink = ""; extra = {};
          if (type === "1") { // another name for a file already seen
            const same = files.get(link);
            if (same) files.set(name, { ...same, name });
            continue;
          }
          if (holes) { // a file stored without its empty parts: listed with its true size, and not kept
            for (let more = type === "S" && b[482]; more;) { const b2 = await exact(BLOCK); if (!b2) return; more = b2[504]; }
            files.set(name, { name, size: whole >= 0 ? whole : 0, when, at: -1, from: -1 });
            if (!(await skip(size + padding(size)))) return;
            continue;
          }
          // Links, devices and the like have no contents, whatever the size says.
          if (!"07".includes(type)) { if (type > "7" && !(await skip(size + padding(size)))) return; continue; }
          if (name.endsWith("/")) continue;
          if (files.size >= MOST_FILES) { short = true; return; }
          const file = { name, size, when, at: -1, from: passed };
          files.delete(name);
          files.set(name, file);
          if (held + size <= most && want(name, size)) {
            const from = held;
            for (let left = size; left > 0;) {
              const part = await some(left);
              if (!part) { short = true; return; }
              left -= part.length;
              held += part.length;
              yield part.slice();
            }
            file.at = from;
            if (!(await skip(padding(size)))) return;
          } else if (!(await skip(size + padding(size)))) return;
        }
      }
      const parts = kept();
      const blob = await toBlob(async () => { const r = await parts.next(); return r.done ? null : r.value; });
      return { files: [...files.values()], blob, short, why };
    }

    async function toBlob(next) {
      let failed = null;
      const stream = new ReadableStream({
        async pull(c) {
          try {
            const chunk = await next();
            if (chunk) c.enqueue(chunk);
            else c.close();
          } catch (e) { failed = e; c.error(e); }
        },
      });
      try { return await new Response(stream).blob(); }
      catch (e) { throw failed || e; } // the browser's own error does not say what went wrong
    }

    // ---------------------------------------------------------------- archives that are not opened
    const OTHERS = [["7z", [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], ["xz", [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]], ["zstd", [0x28, 0xb5, 0x2f, 0xfd]],
      ["bzip2", [0x42, 0x5a, 0x68, null, 0x31, 0x41, 0x59, 0x26]], ["rar", [0x52, 0x61, 0x72, 0x21, 0x1a, 7]]];
    function cannotOpen(head) {
      const other = OTHERS.find(([, magic]) => magic.every((x, i) => x === null || head[i] === x));
      return other ? `This archive is ${other[0]}, which the browser cannot open. Unpack it first, then drop the folder here.` : "";
    }

    // ---------------------------------------------------------------- bodyfiles
    // hash|name|inode|mode|user|group|size|opened|modified|changed|created, the times in Unix seconds. A name can hold
    // the separator, so the fields after it are counted from the end.
    const BODY = /^[0-9A-Fa-f]*\|(.+)\|[^|]*\|([^|]*)\|[0-9]*\|[0-9]*\|([0-9]+)\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?\|(-?[0-9]+)(?:\.[0-9]+)?$/;
    const unixTime = (s) => { const n = Number(s); return n > 0 && n < 253402300800 ? new Date(n * 1000).toISOString().slice(0, 19).replace("T", " ") : ""; };
    function bodyRow(line) {
      const m = BODY.exec(line);
      if (!m) return null;
      const mode = m[2], again = m[1].endsWith(" ($FILE_NAME)"); // the same file, with its other set of times
      let path = m[1].replace(/ \(deleted(?:-realloc)?\)$/, "");
      const gone = path !== m[1];
      // A link is "name -> target", and UAC leaves a quote after the name.
      if (mode.startsWith("l")) path = path.split(path.includes("' -> ") ? "' -> " : " -> ")[0];
      // On Linux a backslash is part of a name, not a separator, so it is written %5C.
      if (path.startsWith("/")) path = path.replace(/\\(['"\\])/g, "$1").replaceAll("\\", "%5C");
      return { path, again, gone, folder: mode.startsWith("d"), size: Number(m[3]),
        accessed: unixTime(m[4]), modified: unixTime(m[5]), changed: unixTime(m[6]), created: unixTime(m[7]) };
    }

    return { inflate64, isTar, untar, toBlob, cannotOpen, bodyRow };
  }
  root.TRAWL_UNPACK = unpack;
})(typeof window === "undefined" ? self : window);
