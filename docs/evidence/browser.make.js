// Writes made-up browser history in the real format, a SQLite database, for the demo and the tests.
// docs/evidence/browser.js reads it, and so does SQLite itself (tests/test_evidence_browser.py checks that).
// Each returns a Uint8Array. Times are Unix seconds, UTC. The same words always give the same bytes.
//
//   const make = TRAWL_MAKERS.browser();
//
//   make.chrome({                     // the file `History`, the same for Chrome and Edge: its folder says which
//     visits: [{ t: 1773358800, url: "https://files.example.com/", title: "Shared files", typed: true },
//              { t: 1773358860, url: "https://files.example.com/a", title: "A" }],
//         // `transition` gives Chrome's own number instead of `typed`; `device` is any text for a visit synced from elsewhere;
//         // `spent` is how many seconds the page was open
//     searches: [{ t: 1773358700, term: "how to copy a whole drive", url: "https://search.example.com/?q=copy" }],
//         // `url` may be left out. A search is also a visit, to the page of results
//     downloads: [{ t: 1773358900, path: "C:\\Users\\j.example\\Downloads\\tool.zip", url: "https://files.example.com/tool.zip", size: 4404019 }],
//         // also: urls (the chain of addresses, in place of url), end, received, state (1 finished, 0 going, 2 cancelled,
//         // 4 broken off), danger (Chrome's danger_type: 0 safe, 4 what Edge leaves on ordinary files, 1 dangerous), page (the page it was on), referrer, mime
//   })
//
//   make.firefox({ visits: [...], downloads: [...] })     // the file `places.sqlite`, with the same visits and downloads
//         // `type` gives Firefox's own visit_type; a download's state is 1 finished, 2 failed, 3 cancelled, 8 blocked
//
//   make.sqlite([{ sql: "CREATE TABLE notes(id INTEGER PRIMARY KEY, text TEXT)", rows: [[1, "one"], [2, "two"]] }])
//         // any tables. A value is null, a number, a BigInt, a string or a Uint8Array. A row's number is its
//         // INTEGER PRIMARY KEY when the table has one as its first column, else its place in the list.
//         // Leave out UNIQUE and every other PRIMARY KEY: they need an index, and this writes none.
//
// All three also take, last, { pageSize: 4096, wal: false }: 512 to 65536, and whether the header says WAL mode.
(function (root) {
  "use strict";
  function maker() {
    // ---- the SQLite format: https://sqlite.org/fileformat2.html
    const utf8 = new TextEncoder();
    const join = (parts) => {
      let n = 0, o = 0;
      for (const p of parts) n += p.length;
      const out = new Uint8Array(n);
      for (const p of parts) { out.set(p, o); o += p.length; }
      return out;
    };
    const put16 = (b, o, v) => { b[o] = (v >>> 8) & 255; b[o + 1] = v & 255; };
    const put32 = (b, o, v) => { put16(b, o, v >>> 16); put16(b, o + 2, v & 65535); };
    function varint(v) { // for 0 to 2^53, which is all this needs
      const out = [v % 128];
      while ((v = Math.floor(v / 128)) > 0) out.unshift((v % 128) + 128);
      return out;
    }
    const RANGES = [[1, 1], [2, 2], [3, 3], [4, 4], [5, 6], [6, 8]]; // serial type, bytes
    function field(v) {
      if (v === null || v === undefined) return [0, []];
      if (typeof v === "string") { const b = utf8.encode(v); return [b.length * 2 + 13, b]; }
      if (v instanceof Uint8Array) return [v.length * 2 + 12, v];
      if (typeof v === "boolean") v = v ? 1 : 0;
      if (typeof v === "number" && !Number.isInteger(v)) { const b = new Uint8Array(8); new DataView(b.buffer).setFloat64(0, v); return [7, b]; }
      if (v == 0 || v == 1) return [v == 1 ? 9 : 8, []];
      const big = BigInt(v);
      for (const [type, n] of RANGES) {
        if (BigInt.asIntN(n * 8, big) !== big) continue;
        const b = new Uint8Array(n);
        for (let i = 0; i < n; i++) b[n - 1 - i] = Number((big >> BigInt(i * 8)) & 255n);
        return [type, b];
      }
      throw new Error("A whole number here has to fit in 64 bits.");
    }
    function record(row) {
      const fields = row.map(field), types = fields.flatMap(([type]) => varint(type));
      let head = types.length + 1;
      while (varint(head).length + types.length !== head) head = varint(head).length + types.length;
      return join([varint(head), types, ...fields.map(([, b]) => b)]);
    }

    function sqlite(tables, options) {
      const { pageSize: size = 4096, wal = false } = options || {};
      if (size < 512 || size > 65536 || size & (size - 1)) throw new Error("A page is 512 to 65536 bytes, and a power of two.");
      const pages = [new Uint8Array(size)]; // pages[0] is page 1
      const add = () => pages.push(new Uint8Array(size)); // gives the new page's number
      const X = size - 35, M = Math.floor(((size - 12) * 32) / 255) - 23;

      function cell(id, row) {
        const data = record(row), n = data.length;
        if (n <= X) return join([varint(n), varint(id), data]);
        const K = M + ((n - M) % (size - 4)), here = K <= X ? K : M, link = new Uint8Array(4);
        let from = link, place = 0;
        for (let o = here; o < n; o += size - 4) {
          const page = add(), b = pages[page - 1];
          put32(from, place, page);
          b.set(data.subarray(o, o + size - 4), 4);
          from = b; place = 0;
        }
        return join([varint(n), varint(id), data.subarray(0, here), link]);
      }
      // Fills a page with cells. Page 1 starts with the file's own header.
      function fill(page, type, cells, right) {
        const b = pages[page - 1], h = page === 1 ? 100 : 0, list = h + (right ? 12 : 8);
        let end = size;
        cells.forEach((c, i) => { end -= c.length; b.set(c, end); put16(b, list + i * 2, end); });
        b[h] = type;
        put16(b, h + 3, cells.length);
        put16(b, h + 5, end & 65535); // 65536 is written as 0
        if (right) put32(b, h + 8, right);
      }
      // A table's pages. `cells` is [[row number, cell]], in order of number. Gives the first page's number.
      function tree(cells, first) {
        const room = (page) => size - 8 - (page === 1 ? 100 : 0);
        const groups = [[]];
        let used = 0;
        const whole = cells.reduce((n, [, c]) => n + c.length + 2, 0);
        if (whole <= room(first)) { const page = first || add(); fill(page, 13, cells.map(([, c]) => c)); return page; }
        for (const one of cells) {
          if (used + one[1].length + 2 > room(0)) { groups.push([]); used = 0; }
          groups[groups.length - 1].push(one);
          used += one[1].length + 2;
        }
        let level = groups.map((g) => { const page = add(); fill(page, 13, g.map(([, c]) => c)); return [g[g.length - 1][0], page]; });
        // Pages of pointers, until one page points at all the rest. A pointer takes at most 15 bytes with its place.
        for (;;) {
          const top = level.length <= Math.floor((size - 112) / 15) + 1, most = top ? level.length : Math.floor((size - 12) / 15) + 1, up = [];
          for (let i = 0; i < level.length;) {
            let n = Math.min(most, level.length - i);
            if (level.length - i - n === 1) n--; // never leave one page alone
            const g = level.slice(i, i + n), page = (top && first) || add();
            fill(page, 5, g.slice(0, -1).map(([id, child]) => { const link = new Uint8Array(4); put32(link, 0, child); return join([link, varint(id)]); }), g[n - 1][1]);
            up.push([g[n - 1][0], page]);
            i += n;
          }
          if (top) return up[0][1];
          level = up;
        }
      }

      const schema = tables.map(({ sql, rows }, i) => {
        const [, name] = /^CREATE TABLE\s+(\w+)/.exec(sql) || [];
        if (!name) throw new Error("A table starts with CREATE TABLE and its name.");
        const own = /^[^(]*\(\s*\w+\s+INTEGER\s+PRIMARY\s+KEY\b/i.test(sql);
        const cells = rows.map((row, at) => (own ? [Number(row[0]), [null, ...row.slice(1)]] : [at + 1, row]));
        cells.sort((a, b) => a[0] - b[0]);
        cells.forEach(([id], at) => { if (!(id > 0) || (at && cells[at - 1][0] === id)) throw new Error(`Two rows of ${name} have the number ${id}, or it is not above 0.`); });
        return [i + 1, ["table", name, name, tree(cells.map(([id, row]) => [id, cell(id, row)])), sql]];
      });
      tree(schema.map(([id, row]) => [id, cell(id, row)]), 1);

      const head = pages[0];
      head.set(utf8.encode("SQLite format 3\0"));
      put16(head, 16, size === 65536 ? 1 : size);
      head.set([wal ? 2 : 1, wal ? 2 : 1, 0, 64, 32, 32], 18);
      for (const [at, v] of [[24, 1], [28, pages.length], [40, 1], [44, 4], [56, 1], [92, 1], [96, 3045000]]) put32(head, at, v);
      return join(pages);
    }

    // ---- what the browsers put in it
    const chromeTime = (t) => (t ? BigInt(Math.round(t * 1e6)) + 11644473600000000n : 0);
    const micro = (t) => Math.round(t * 1e6);
    const hash = (text, seed) => { let h = (0x811c9dc5 ^ seed) >>> 0; for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193) >>> 0; return h; };
    const hex = (text, n) => { let s = ""; for (let i = 0; s.length < n; i++) s += hash(text, i).toString(16).padStart(8, "0"); return s.slice(0, n); };
    const guid = (text) => { const h = hex(text, 32); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20)}`; };
    const byTime = (list) => [...(list || [])].sort((a, b) => a.t - b.t);
    const chainOf = (d) => (d.urls && d.urls.length ? d.urls : [d.url || ""]);
    // One entry for each address, numbered in the order they were first seen.
    function addresses() {
      const all = new Map();
      return { all, see(v, typed) {
        const p = all.get(v.url) || { id: all.size + 1, url: v.url, title: "", count: 0, typed: 0, last: 0 };
        all.set(v.url, p);
        if (v.title) p.title = v.title;
        p.count++; p.typed += typed ? 1 : 0; p.last = Math.max(p.last, v.t);
        return p;
      } };
    }

    function chrome(given, options) {
      const { visits, searches, downloads } = given || {}, urls = addresses(), terms = [], rows = [];
      const asked = (searches || []).map((s) => ({ transition: 0x30000005, title: s.term + " - Search", ...s, url: s.url || "https://search.example.com/search?q=" + encodeURIComponent(s.term) }));
      for (const v of byTime([...(visits || []), ...asked])) {
        const how = v.transition === undefined ? 0x30000000 + (v.typed ? 1 : 0) : v.transition, u = urls.see(v, (how & 255) === 1);
        // Chrome keeps the transition as a signed 32-bit number.
        rows.push([rows.length + 1, u.id, chromeTime(v.t), 0, "", how | 0, 0, Math.round((v.spent || 0) * 1e6), 0, 0, v.device ? guid(v.device) : "", 0, 0, 0, 1, "", 0]);
        if (v.term !== undefined && !terms.some((k) => k[1] === u.id)) terms.push([2, u.id, v.term, v.term.toLowerCase()]);
      }
      const saved = byTime(downloads), chains = [];
      const got = saved.map((d, i) => {
        const chain = chainOf(d), state = d.state === undefined ? 1 : d.state, size = d.size || 0, received = d.received === undefined ? size : d.received;
        chain.forEach((url, at) => chains.push([i + 1, at, url]));
        return [i + 1, guid(d.path + d.t), d.path, d.path, chromeTime(d.t), received, size, state, d.danger || 0, state === 4 ? 20 : state === 2 ? 40 : 0, new Uint8Array(0),
          state ? chromeTime(d.end || d.t + 2) : 0, 0, 0, 0, d.referrer || d.page || "", "", "", d.page || "", "", "", "", "", "", "", "", d.mime || "", d.mime || ""];
      });
      return sqlite([
        { sql: "CREATE TABLE meta(key LONGVARCHAR NOT NULL, value LONGVARCHAR)", rows: [["mmap_status", "-1"], ["version", "70"], ["last_compatible_version", "16"]] },
        { sql: "CREATE TABLE urls(id INTEGER PRIMARY KEY,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)",
          rows: [...urls.all.values()].map((u) => [u.id, u.url, u.title, u.count, u.typed, chromeTime(u.last), 0]) },
        { sql: "CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,app_id TEXT,visited_link_id INTEGER DEFAULT 0 NOT NULL)", rows },
        { sql: "CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL)", rows: terms },
        { sql: "CREATE TABLE downloads(id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL)", rows: got },
        { sql: "CREATE TABLE downloads_url_chains(id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL)", rows: chains },
      ], options);
    }

    const fileUrl = (path) => (path.startsWith("\\\\") ? "file:" : "file:///") + encodeURI(path.replace(/\\/g, "/")).replace(/[#?]/g, encodeURIComponent);
    function firefox(given, options) {
      const { visits, downloads } = given || {}, places = addresses(), rows = [], annos = [];
      const saved = byTime(downloads).map((d) => ({ ...d, url: chainOf(d)[chainOf(d).length - 1] }));
      const seen = byTime([...(visits || []), ...saved.map((d) => ({ t: d.t, url: d.url, type: 7 }))]);
      for (const v of seen) { const type = v.type || (v.typed ? 2 : 1), p = places.see(v, type === 2); rows.push([rows.length + 1, 0, p.id, micro(v.t), type, 0, 0]); }
      // Firefox keeps one download for each address, the newest.
      for (const d of new Map(saved.map((one) => [one.url, one])).values()) {
        const place = places.all.get(d.url).id, end = d.end || d.t + 2, state = d.state === undefined ? 1 : d.state;
        annos.push([annos.length + 1, place, 1, fileUrl(d.path), 0, 4, 3, micro(d.t), micro(d.t)]);
        annos.push([annos.length + 1, place, 2, JSON.stringify({ state, endTime: Math.round(end * 1000), fileSize: d.size || 0, ...(state === 8 ? { reputationCheckVerdict: "Malware" } : {}) }), 0, 4, 3, micro(end), micro(end)]);
      }
      const hostOf = (url) => { const m = /^\w+:\/\/([^/:?#]+)/.exec(url); return m ? m[1] : ""; };
      return sqlite([
        { sql: "CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0)",
          rows: [...places.all.values()].map((p) => [p.id, p.url, p.title || null, [...hostOf(p.url)].reverse().join("") + ".", p.count, 0, p.typed ? 1 : 0, 100, micro(p.last), hex(p.url, 12), 0, hash(p.url, 0), null, null, null, null, 0, null, 0]) },
        { sql: "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL)", rows },
        { sql: "CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32) NOT NULL)", rows: [[1, "downloads/destinationFileURI"], [2, "downloads/metaData"]] },
        { sql: "CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0)", rows: annos },
      ], options);
    }
    return { chrome, firefox, sqlite };
  }
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).browser = maker;
})(typeof window !== "undefined" ? window : globalThis);
