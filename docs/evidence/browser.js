// Reads the history a web browser keeps: `History` from Chrome, Edge and other Chromium browsers, and
// `places.sqlite` from Firefox. Both are SQLite databases, so most of this is a small reader of that format
// (https://sqlite.org/fileformat2.html): tables only, never indexes, and only the tables named in WANTED.
// A database that holds saved passwords, cookies or form data is not read at all.
// docs/evidence/README.md says what a reader is given and what it returns. `tables(bytes)` is for the tests.
(function (root) {
  "use strict";
  function reader() {
    const KEEP = 100000, LISTED = 200, FULL = Infinity;
    const NEVER = ["logins", "cookies", "autofill", "credit_cards", "moz_cookies", "moz_logins", "moz_formhistory"];
    const WANTED = {
      chromium: ["urls", "visits", "downloads", "downloads_url_chains", "keyword_search_terms"],
      firefox: ["moz_places", "moz_historyvisits", "moz_annos", "moz_anno_attributes"],
    };
    // What Chrome's danger_type says when it is not "safe". Each finishes the line about the download.
    const DANGER = { 1: "flagged as dangerous by the browser", 4: "not fully checked by the browser", 5: "flagged as uncommon by the browser", 6: "flagged as dangerous by the browser and kept anyway" };
    for (const n of [2, 3, 7, 8, 16, 19]) DANGER[n] = DANGER[1];

    // ---- bytes
    const u16 = (b, o) => (b[o] << 8) | b[o + 1];
    const u32 = (b, o) => b[o] * 16777216 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);
    const utf8 = new TextDecoder("utf-8", { ignoreBOM: true }), utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    // A varint: the number, with the place after it left in `next`. One that runs past `to` gives -1.
    let next = 0;
    function varint(b, o, to) {
      let v = 0;
      for (let i = 0; i < 8; i++) {
        if (o >= to) return -1;
        const c = b[o++];
        v = v * 128 + (c & 127);
        if (c < 128) { next = o; return v; }
      }
      if (o >= to) return -1;
      next = o + 1;
      return whole(BigInt.asIntN(64, (BigInt(v) << 8n) | BigInt(b[o])));
    }
    // A number when it is exact as one. Chrome's times are not, and stay a BigInt.
    const whole = (big) => (big >= -9007199254740991n && big <= 9007199254740991n ? Number(big) : big);
    const WIDTH = [0, 1, 2, 3, 4, 6, 8, 8, 0, 0];
    const widthOf = (type) => (type < 10 ? WIDTH[type] : type < 12 ? 0 : Math.floor((type - 12) / 2));

    // ---- the database
    function database(b) {
      if (!b || b.length < 512) return null;
      const magic = "SQLite format 3\0";
      for (let i = 0; i < 16; i++) if (b[i] !== magic.charCodeAt(i)) return null;
      const size = u16(b, 16) === 1 ? 65536 : u16(b, 16), usable = size - b[20], encoding = u32(b, 56);
      const db = { wal: b[19] === 2, short: false, damaged: 0, lost: 0, tables: new Map(), rows };
      if (size < 512 || size & (size - 1) || usable < 480) { db.damaged = 1; return db; }
      const pages = Math.floor(b.length / size);
      // The header's page count is only true when the last program to write the file kept it.
      if (b.length % size || (u32(b, 24) === u32(b, 92) && u32(b, 28) > pages)) db.short = true;

      function text(buf, from, to, most) {
        to = Math.min(to, from + most * 4);
        let s;
        if (encoding === 2 || encoding === 3) {
          let part = buf.subarray(from, to - ((to - from) & 1));
          if (encoding === 3) { part = part.slice(); for (let i = 0; i < part.length; i += 2) { const c = part[i]; part[i] = part[i + 1]; part[i + 1] = c; } }
          s = utf16.decode(part);
        } else s = utf8.decode(buf.subarray(from, to));
        return clip(s, most);
      }
      function value(buf, type, o, most) {
        if (type >= 13 && type & 1) return text(buf, o, o + widthOf(type), most);
        switch (type) {
          case 1: return (buf[o] << 24) >> 24;
          case 2: return (u16(buf, o) << 16) >> 16;
          case 3: return ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8)) >> 8;
          case 4: return u32(buf, o) | 0;
          case 5: return ((u16(buf, o) << 16) >> 16) * 4294967296 + u32(buf, o + 2);
          case 6: return whole(BigInt.asIntN(64, (BigInt(u32(buf, o)) << 32n) | BigInt(u32(buf, o + 4))));
          case 7: return new DataView(buf.buffer, buf.byteOffset + o, 8).getFloat64(0);
          case 8: return 0;
          case 9: return 1;
        }
        return null; // NULL, or bytes, which nothing here needs
      }

      // Every row of the table whose first page is `first`. `wanted` is the columns' places in the record (-1
      // for the row's own number, null for one the table does not have), `most` how much text of each to keep.
      function walk(first, wanted, most, fn) {
        const seen = new Uint8Array(pages + 1), stack = [first], U = usable, X = U - 35, M = Math.floor(((U - 12) * 32) / 255) - 23;
        const last = Math.max(-1, ...wanted.map((c) => (c === null ? -1 : c))), types = [], places = [];
        let spare = pages; // pages of overflow left to follow: a real file uses each once

        // The first `need` bytes of a row that goes on in other pages, or null when they are not all there.
        function gather(o, here, page, need) {
          const chain = new Set();
          for (let have = here; have < need; have += U - 4) {
            if (page < 2 || page > pages || chain.has(page) || spare-- <= 0) return null;
            chain.add(page);
            page = u32(b, (page - 1) * size);
          }
          const out = new Uint8Array(need); // only now: a damaged length must not cost memory
          out.set(b.subarray(o, o + here));
          let have = here;
          for (const n of chain) { const at = (n - 1) * size + 4, take = Math.min(U - 4, need - have); out.set(b.subarray(at, at + take), have); have += take; }
          return out;
        }
        function row(o, here, total, page, id) {
          let buf = b, base = o, end = o + here;
          const more = (need) => { if (need <= end - base) return true; const got = here < total ? gather(o, here, page, need) : null; if (!got) return false; buf = got; base = 0; end = need; return true; };
          let head = varint(buf, base, end);
          if (!(head >= 1 && head <= total) || !more(head)) return false;
          let at = varint(buf, base, end) < 0 ? 0 : next, stop = base + head, body = head, n = 0, need = head;
          while (at < stop && n <= last) {
            const type = varint(buf, at, stop);
            if (!(type >= 0)) return false;
            at = next;
            const width = widthOf(type), keep = wanted.indexOf(n);
            types[n] = type; places[n] = body;
            if (keep >= 0) need = Math.max(need, body + Math.min(width, most[keep] * 4));
            body += width;
            if (body > total) return false;
            n++;
          }
          if (!more(need)) return false;
          // A column added after the row was written is not in it.
          fn(wanted.map((c, i) => (c === null ? null : c === -1 ? id : c < n ? value(buf, types[c], base + places[c], most[i]) : null)), id);
          return true;
        }

        while (stack.length) {
          const page = stack.pop();
          if (!(page >= 1 && page <= pages) || seen[page]) { db.damaged++; continue; }
          seen[page] = 1;
          const at = (page - 1) * size, h = page === 1 ? at + 100 : at, end = at + U, inner = b[h] === 5, count = u16(b, h + 3), list = h + (inner ? 12 : 8);
          if ((!inner && b[h] !== 13) || list + count * 2 > end) { db.damaged++; continue; }
          if (inner) {
            stack.push(u32(b, h + 8));
            for (let i = count - 1; i >= 0; i--) { const c = at + u16(b, list + i * 2); if (c >= list && c + 4 <= end) stack.push(u32(b, c)); else db.damaged++; }
            continue;
          }
          let room = U; // cells never share bytes, so together they fit in the page
          for (let i = 0; i < count; i++) {
            const c = at + u16(b, list + i * 2);
            if (c < list + count * 2 || c >= end) { db.lost++; continue; }
            const total = varint(b, c, end), afterTotal = next, id = total < 0 ? 0 : varint(b, afterTotal, end), o = next;
            if (!(total >= 1 && total <= b.length)) { db.lost++; continue; }
            let here = total;
            if (total > X) { const K = M + ((total - M) % (U - 4)); here = K <= X ? K : M; }
            const stop = o + here + (here < total ? 4 : 0);
            if (stop > end || (room -= stop - c) < 0) { db.lost++; if (room < 0) break; continue; }
            if (!row(o, here, total, here < total ? u32(b, o + here) : 0, id)) db.lost++;
          }
        }
      }

      // Rows of a table by name, each an array with the columns asked for, in the order asked.
      function rows(name, columns, fn, most) {
        const table = db.tables.get(name);
        if (!table) return;
        const names = columnsOf(table.sql);
        walk(table.first, columns.map((c) => { const i = names.list.indexOf(c.toLowerCase()); return i < 0 ? null : i === names.id ? -1 : i; }), columns.map((c, i) => (most && most[i]) || FULL), fn);
      }

      walk(1, [0, 1, 3, 4], [16, 256, FULL, 65536], ([type, name, first, sql]) => {
        if (type === "table" && typeof name === "string" && typeof first === "number" && first > 0) db.tables.set(name.toLowerCase(), { first, sql: String(sql || "") });
      });
      return db;
    }

    // The columns of a CREATE TABLE in order, and which one is the row's own number (INTEGER PRIMARY KEY).
    function columnsOf(sql) {
      const words = sql.match(/--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:[^"]+|"")*"?|'(?:[^']+|'')*'?|`(?:[^`]+|``)*`?|\[[^\]]*\]?|[(),]|[^\s(),"'`[]+/g) || [];
      const list = [], parts = [];
      let deep = 0, part = [];
      for (const w of words) {
        if (w.startsWith("--") || w.startsWith("/*")) continue;
        if (w === "(" && !deep++) continue;
        if (w === ")" && !--deep) break;
        if (!deep) continue;
        if (w === "," && deep === 1) { parts.push(part); part = []; } else part.push(w);
      }
      if (part.length) parts.push(part);
      const bare = (w) => (/^["'`[]/.test(w) ? w.slice(1, -1).replace(/""/g, '"').replace(/``/g, "`") : w).toLowerCase();
      let id = -1, key = "";
      const integers = [];
      for (const p of parts) {
        const says = p.map((w) => w.toUpperCase());
        if (/^(?:CONSTRAINT|PRIMARY|UNIQUE|CHECK|FOREIGN)$/.test(says[0])) {
          const k = says.indexOf("PRIMARY");
          if (k >= 0 && says[k + 1] === "KEY" && says[k + 2] === "(" && says[k + 4] === ")") key = bare(p[k + 3]);
          continue;
        }
        const k = says.indexOf("PRIMARY");
        if (says[1] === "INTEGER" && (!says[2] || /^(?:PRIMARY|NOT|NULL|UNIQUE|DEFAULT|CHECK|CONSTRAINT|REFERENCES|COLLATE)$/.test(says[2]))) {
          integers.push(bare(p[0]));
          if (k > 0 && says[k + 1] === "KEY" && says[k + 2] !== "DESC") id = list.length;
        }
        list.push(bare(p[0]));
      }
      if (id < 0 && key && integers.includes(key)) id = list.indexOf(key);
      return { list, id };
    }

    // ---- words
    const clip = (s, most) => { if (s.length <= most) return s; const c = s.charCodeAt(most - 1); return s.slice(0, c >= 0xd800 && c < 0xdc00 ? most - 1 : most); };
    const short = (s, most) => (s.length > most ? clip(s, most - 1) + "\u2026" : s);
    const tidy = (s) => (typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim() : "");
    const num = (v) => (typeof v === "number" ? v : 0);
    const str = (s) => (typeof s === "string" ? s : "");
    const count = (n) => String(n).replace(/\B(?=(?:\d{3})+$)/g, ",");
    const many = (n, one, more) => `${count(n)} ${n === 1 ? one : more}`;
    const sizeOf = (v) => { const units = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0, x = v; while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; } return (i ? x.toFixed(1) : String(x)) + " " + units[i]; };
    const hostOf = (url) => { const m = /^(?:blob:|view-source:)?[a-z][a-z0-9+.-]*:\/\/(?:[^/?#]*@)?(\[[^\]/?#]*\]|[^/?#:]+)/i.exec(url); return m ? m[1].toLowerCase() : ""; };
    const line = (title, url) => [short(tidy(title), 80), short(tidy(url), 200)].filter(Boolean).join(" \u00b7 ");
    // Microseconds since `epoch` (in Unix seconds) as Unix seconds with their fraction, or 0 when it is no real time.
    function seconds(v, epoch) {
      let s = 0;
      if (typeof v === "bigint") s = Number(v / 1000000n) + epoch + Number(v % 1000000n) / 1e6;
      else if (typeof v === "number") s = Math.floor(v / 1e6) + epoch + (v % 1e6) / 1e6;
      return s > 315532800 && s < 4102444800 ? s : 0; // 1980 to 2100
    }

    // The newest visits, oldest first. Each is held as numbers until it is known which are kept.
    function visitsOf() {
      const T = [], U = [], W = [];
      let timeless = 0;
      return {
        add(t, url, what) { if (t) { T.push(t); U.push(url); W.push(what); } else timeless++; },
        done(out, notes) {
          const order = new Uint32Array(T.length);
          for (let i = 0; i < order.length; i++) order[i] = i;
          order.sort((x, y) => T[x] - T[y] || x - y);
          if (order.length) { out.from = Math.floor(T[order[0]]); out.to = Math.floor(T[order[order.length - 1]]); }
          const left = Math.max(0, order.length - KEEP);
          if (left) notes.push(`Only the newest ${count(KEEP)} visits are shown. ${many(left, "older one was", "older ones were")} left out.`);
          if (timeless) notes.push(`${many(timeless, "visit has", "visits have")} no usable time and ${timeless === 1 ? "is" : "are"} not shown.`);
          return Array.from(order.subarray(left), (i) => ({ t: Math.floor(T[i]), url: U[i], what: W[i] }));
        },
      };
    }
    function finish(out, notes, downloads, visits) {
      let events = downloads;
      if (events.length > KEEP) {
        events.sort((x, y) => x.t - y.t);
        notes.push(`Only the newest ${count(KEEP)} downloads are shown. ${many(events.length - KEEP, "older one was", "older ones were")} left out.`);
        events = events.slice(-KEEP);
      }
      out.events = events.concat(visits).sort((x, y) => x.t - y.t);
      return out;
    }
    const NOT_THERE = "The address of this page could not be read";

    // ---- Chrome, Edge and the rest
    function chromium(db, where) {
      const at = ("\\" + where.path + "\\" + where.folder + "\\").replace(/\//g, "\\");
      const named = /\\Google\\Chrome[^\\]*\\/i.test(at) ? "Chrome" : /\\Microsoft\\Edge[^\\]*\\/i.test(at) ? "Edge" : "";
      const app = named || "a Chromium browser", who = where.user, notes = [], EPOCH = -11644473600;
      const out = { what: named ? named + " history" : "History of a Chromium browser", records: 0 };

      const list = visitsOf();
      let synced = 0;
      db.rows("visits", ["url", "visit_time", "transition", "originator_cache_guid"], ([url, time, how, guid]) => {
        out.records++;
        const kind = typeof how === "number" ? how & 255 : 0, redirect = typeof how === "number" && ((how >>> 0) & 0xc0000000) !== 0;
        // A page a typed address sent the browser on to is marked typed too, but nobody typed it.
        list.add(seconds(time, EPOCH), url, (kind === 1 && !redirect ? 1 : 0) | (guid ? 2 : 0));
        if (guid) synced++;
      }, [0, 0, 0, 8]);
      const visits = list.done(out, notes);

      const found = [];
      db.rows("keyword_search_terms", ["url_id", "term"], ([url, term]) => { out.records++; term = tidy(term); if (term) found.push({ url, term: short(term, 500), t: 0 }); }, [0, 501]);

      const need = new Set(visits.map((v) => v.url)), pages = new Map();
      for (const f of found) need.add(f.url);
      db.rows("urls", ["id", "url", "title", "last_visit_time"], ([id, url, title, last]) => {
        out.records++;
        if (need.has(id)) pages.set(id, { url: str(url), title: str(title), t: seconds(last, EPOCH) });
      }, [0, 301, 200, 0]);

      const chains = new Map();
      db.rows("downloads_url_chains", ["id", "chain_index", "url"], ([id, i, url]) => {
        out.records++;
        const had = chains.get(id);
        if (typeof url === "string" && (!had || i >= had.i)) chains.set(id, { i, url });
      }, [0, 0, 1000]);
      const downloads = [];
      let timeless = 0;
      db.rows("downloads", ["id", "target_path", "current_path", "start_time", "end_time", "received_bytes", "total_bytes", "state", "danger_type", "tab_url", "referrer", "mime_type"], ([id, target, current, start, end, received, all, state, danger, tab, referrer, mime]) => {
        out.records++;
        const t = Math.floor(seconds(start, EPOCH) || seconds(end, EPOCH));
        if (!t) { timeless++; return; }
        const url = chains.has(id) ? chains.get(id).url : "", page = str(tab) || str(referrer), host = hostOf(url) || hostOf(page);
        const got = num(received), total = num(all);
        const bytes = state !== 1 && got >= 0 && total > got ? `${sizeOf(got)} of ${sizeOf(total)}` : got > 0 || total > 0 ? sizeOf(got > 0 ? got : total) : "";
        const e = { t, kind: "download", what: "Downloaded a file", who, path: str(target) || str(current),
          detail: [host && "From " + host, bytes, "in " + app, state !== 1 && "not finished", DANGER[danger]].filter(Boolean).join(", "), from: "History, downloads", url: short(url, 300), host };
        e.detail = e.detail[0].toUpperCase() + e.detail.slice(1);
        if (page && page !== url) e.page = short(page, 300);
        if (str(mime)) e.mime = mime;
        downloads.push(e);
      }, [0, 0, 0, 0, 0, 0, 0, 0, 0, 1000, 1000, 100]);
      if (timeless) notes.push(`${many(timeless, "download has", "downloads have")} no usable time and ${timeless === 1 ? "is" : "are"} not shown.`);
      if (synced) notes.push(`${many(synced, "visit was", "visits were")} made on another device signed in to the same account and copied here. ${synced === 1 ? "It says" : "They say"} so.`);

      finish(out, notes, downloads, visits.map(({ t, url, what }) => {
        const p = pages.get(url) || { url: "", title: "" };
        return { t, kind: "visit", what: what & 1 ? "Typed an address" : "Visited a page", who, detail: (line(p.title, p.url) || NOT_THERE) + (what & 2 ? " (on another device, copied by sync)" : ""), from: "History, visits", host: hostOf(p.url) };
      }));

      if (found.length) {
        for (const f of found) f.t = (pages.get(f.url) || f).t;
        found.sort((x, y) => y.t - x.t);
        const rows = [...new Set(found.map((f) => f.term))];
        if (rows.length > LISTED) notes.push(`Only the newest ${LISTED} of ${count(rows.length)} searches are listed.`);
        out.lists = [{ title: "Searched for, in " + app, who, from: "History, keyword_search_terms", t: Math.floor(found[0].t), rows: rows.slice(0, LISTED) }];
      }
      return [out, notes];
    }

    // ---- Firefox
    // file:///C:/Users/j.example/a%20b.zip as Windows writes it.
    function fromFileUrl(uri) {
      if (!/^file:/i.test(uri)) return uri;
      let s = uri.slice(5);
      try { s = decodeURIComponent(s); } catch (e) { /* a stray %: as it is */ }
      const local = /^\/{0,3}([a-z]:.*)$/i.exec(s);
      return local ? local[1].replace(/\//g, "\\") : /^\/\/(?:\/\/\/?)?[^/]/.test(s) ? "\\\\" + s.replace(/^\/+/, "").replace(/\//g, "\\") : s.replace(/^\/\/(?=\/)/, "");
    }
    function firefox(db, where) {
      const who = where.user, notes = [], out = { what: "Firefox history", records: 0 }, list = visitsOf();
      db.rows("moz_historyvisits", ["place_id", "visit_date", "visit_type"], ([place, time, how]) => { out.records++; list.add(seconds(time, 0), place, how); });
      const visits = list.done(out, notes);

      const names = new Map(), saved = new Map();
      db.rows("moz_anno_attributes", ["id", "name"], ([id, name]) => { out.records++; if (/^downloads\/(?:destinationFileURI|metaData)$/.test(name)) names.set(id, name.slice(10)); }, [0, 100]);
      if (names.size) db.rows("moz_annos", ["place_id", "anno_attribute_id", "content", "dateAdded", "lastModified"], ([place, kind, content, added, changed]) => {
        out.records++;
        const name = names.get(kind);
        if (!name || typeof content !== "string") return;
        const d = saved.get(place) || {};
        saved.set(place, d);
        d[name] = content;
        if (name === "destinationFileURI") d.t = seconds(added, 0) || seconds(changed, 0);
      });

      const need = new Set(visits.map((v) => v.url)), pages = new Map();
      for (const place of saved.keys()) need.add(place);
      db.rows("moz_places", ["id", "url", "title"], ([id, url, title]) => { out.records++; if (need.has(id)) pages.set(id, { url: str(url), title: str(title) }); }, [0, 1000, 200]);

      const downloads = [];
      let timeless = 0;
      for (const [place, d] of saved) {
        let meta = null;
        try { meta = JSON.parse(d.metaData); } catch (e) { /* none, or cut short */ }
        if (!meta || typeof meta !== "object") meta = {};
        const t = Math.floor(d.t || (typeof meta.endTime === "number" ? seconds(meta.endTime * 1000, 0) : 0));
        if (!t) { timeless++; continue; }
        const url = (pages.get(place) || { url: "" }).url, host = hostOf(url), state = meta.state;
        const e = { t, kind: "download", what: "Downloaded a file", who, path: fromFileUrl(d.destinationFileURI || ""),
          detail: [host && "From " + host, meta.fileSize >= 0 && typeof meta.fileSize === "number" && sizeOf(meta.fileSize), "in Firefox",
            state === undefined ? "with no record that it finished" : state !== 1 && "not finished", (state === 8 || meta.reputationCheckVerdict) && DANGER[1], state === 6 && "blocked by parental controls", meta.deleted === true && "deleted since"].filter(Boolean).join(", "),
          from: "places.sqlite, moz_annos", url: short(url, 300), host };
        e.detail = e.detail[0].toUpperCase() + e.detail.slice(1);
        downloads.push(e);
      }
      if (timeless) notes.push(`${many(timeless, "download has", "downloads have")} no usable time and ${timeless === 1 ? "is" : "are"} not shown.`);
      return [finish(out, notes, downloads, visits.map(({ t, url, what }) => {
        const p = pages.get(url) || { url: "", title: "" };
        return { t, kind: "visit", what: what === 2 ? "Typed an address" : what === 7 ? "Followed a download link" : "Visited a page", who, detail: line(p.title, p.url) || NOT_THERE, from: "places.sqlite, moz_historyvisits", host: hostOf(p.url) };
      })), notes];
    }

    // ---- which it is
    function read(bytes, given) {
      const g = given || {}, where = { path: String(g.path || ""), folder: String(g.folder || ""), name: String(g.name || ""), user: String(g.user || "") };
      const db = database(bytes);
      if (!db) return null;
      const has = (name) => db.tables.has(name), columns = (name) => (has(name) ? columnsOf(db.tables.get(name).sql).list : []);
      if (NEVER.some(has)) return null;
      const kind = has("moz_historyvisits") || has("moz_places") ? "firefox" : (has("urls") && columns("visits").includes("visit_time") && columns("visits").includes("transition")) || (has("downloads") && has("downloads_url_chains")) ? "chromium" : "";
      if (!kind) {
        if ((db.damaged || db.lost) && /^(?:history|places\.sqlite)$/i.test(where.name)) throw new Error("This browser history is damaged: its list of tables cannot be read.");
        return null;
      }
      const [out, notes] = kind === "firefox" ? firefox(db, where) : chromium(db, where);
      const absent = WANTED[kind].filter((name) => !has(name));
      if (absent.length) notes.push(`These tables are missing from the file, so what they hold is not shown: ${absent.join(", ")}.`);
      if (db.wal) notes.push("The browser keeps its latest changes in a separate file beside this one (its name ends in -wal), and that file is not read. The newest visits and downloads may be missing.");
      if (db.short) notes.push("The file is cut short, so some of its rows are missing.");
      if (db.damaged || db.lost) notes.push(`Damage was found and skipped: ${[db.damaged && many(db.damaged, "page", "pages"), db.lost && many(db.lost, "row", "rows")].filter(Boolean).join(" and ")} could not be read.`);
      if (notes.length) out.notes = notes;
      return out;
    }
    // Every row of one table, whole, for checking this against SQLite itself.
    function tables(bytes) {
      const db = database(bytes);
      return db && { names: [...db.tables.keys()], columns: (name) => columnsOf(db.tables.get(name).sql).list, rows: (name, columns) => { const out = []; db.rows(name, columns, (r) => out.push(r)); return out; }, state: db };
    }
    return { read, tables };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).browser = reader;
})(typeof window !== "undefined" ? window : globalThis);
