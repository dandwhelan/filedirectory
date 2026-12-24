// Reads the history a web browser keeps: `History` from Chrome, Edge and every other Chromium browser, and
// `places.sqlite` from Firefox and the browsers made from it. Both are SQLite databases, so the first part is a
// small reader of that format (https://sqlite.org/fileformat2.html): tables only, never indexes.
// `read` takes only the tables named in WANTED. `look` opens the file for a person: the pages, downloads, searches
// and sites, and any other table as it is.
// A database that holds saved passwords, cookies or form data is not read at all, and what an address carries to
// let someone in (a token, a code, a password) is hidden wherever an address is given.
// docs/evidence/README.md says what a reader is given and what it returns. `tables(bytes)` is for the tests.
(function (root) {
  "use strict";
  function reader() {
    const KEEP = 100000, KEEP_FEW = 50000, LISTED = 200, FULL = Infinity;
    const NEVER = ["logins", "cookies", "autofill", "credit_cards", "moz_cookies", "moz_logins", "moz_formhistory"];
    const WANTED = {
      chromium: ["urls", "visits", "downloads", "downloads_url_chains", "keyword_search_terms"],
      firefox: ["moz_places", "moz_historyvisits", "moz_annos", "moz_anno_attributes"],
    };
    // What Chrome's danger_type says when the browser warned about a download, from Chromium's own source
    // (components/download/public/common/download_danger_type.h). Each finishes the line about the download.
    // 4 is no warning: it says the kind of file can do harm and that no check has finished, which is how every
    // ordinary program is left in a browser that checks downloads its own way, as Edge does. Nor are 0, 9 and 15
    // (safe, allowed by the organisation, checked and safe), or 10, 20 and 22 (a check not finished, or failed).
    const DANGER = { 1: "flagged as dangerous by the browser", 5: "flagged as uncommon by the browser", 6: "flagged as dangerous by the browser and kept anyway", 8: "flagged as unwanted software by the browser",
      11: "blocked by the organisation's rules because it has a password", 12: "blocked by the organisation's rules because it is too large", 13: "flagged as sensitive by the organisation's rules", 14: "blocked by the organisation's rules as sensitive",
      16: "flagged as dangerous by the browser after it was opened", 17: "held back by the browser for a closer check", 21: "held back by the browser for a closer check", 23: "blocked by the organisation's rules because it could not be checked",
      24: "sent to Google Drive by the organisation's rules", 25: "sent to OneDrive by the organisation's rules" };
    for (const n of [2, 3, 7, 19]) DANGER[n] = DANGER[1];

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
      const db = { wal: b[19] === 2, short: false, damaged: 0, lost: 0, tables: new Map(), rows, places };
      if (size < 512 || size & (size - 1) || usable < 480) { db.damaged = 1; return db; }
      const pages = Math.floor(b.length / size), endOf = (c) => Math.floor(c / size) * size + usable; // where the page a row starts in ends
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
      function value(buf, type, o, most, bytes) {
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
        // NULL, or bytes: how many there are and the first of them, for the few who ask.
        return bytes && type >= 12 ? { size: widthOf(type), start: buf.slice(o, o + Math.min(widthOf(type), 64)) } : null;
      }

      // Reads rows of one table from where they start. `wanted` is the columns' places in the record (-1 for the
      // row's own number, null for one the table does not have), `most` how much text of each to keep. `keyed` is
      // for a table without row numbers, which SQLite keeps the way it keeps an index.
      function picker(wanted, most, keyed, bytes) {
        const U = usable, M = Math.floor(((U - 12) * 32) / 255) - 23, X = keyed ? Math.floor(((U - 12) * 64) / 255) - 23 : U - 35;
        const last = Math.max(-1, ...wanted.map((c) => (c === null ? -1 : c))), types = [], starts = [];
        let spare = pages; // pages of overflow left to follow: a real file uses each once
        let o = 0, here = 0, total = 0, page = 0, id = 0;
        // The first `need` bytes of a row that goes on in other pages, or null when they are not all there.
        function gather(need) {
          const chain = new Set();
          let p = page;
          for (let have = here; have < need; have += U - 4) {
            if (p < 2 || p > pages || chain.has(p) || spare-- <= 0) return null;
            chain.add(p);
            p = u32(b, (p - 1) * size);
          }
          const out = new Uint8Array(need); // only now: a damaged length must not cost memory
          out.set(b.subarray(o, o + here));
          let have = here;
          for (const n of chain) { const at = (n - 1) * size + 4, take = Math.min(U - 4, need - have); out.set(b.subarray(at, at + take), have); have += take; }
          return out;
        }
        return {
          again() { spare = pages; },
          // Where the row that starts at `c` stops, in a page that ends at `end`. 0 when it is no row.
          measure(c, end) {
            total = varint(b, c, end); o = next; id = 0;
            if (!(total >= 1 && total <= b.length)) return 0;
            if (!keyed) { id = varint(b, o, end); o = next; }
            here = total;
            if (total > X) { const K = M + ((total - M) % (U - 4)); here = K <= X ? K : M; }
            const stop = o + here + (here < total ? 4 : 0);
            page = here < total && stop <= end ? u32(b, o + here) : 0;
            return stop;
          },
          // The row just measured, or null when it cannot be read.
          take() {
            let buf = b, base = o, end = o + here;
            const more = (need) => { if (need <= end - base) return true; const got = here < total ? gather(need) : null; if (!got) return false; buf = got; base = 0; end = need; return true; };
            let head = varint(buf, base, end);
            if (!(head >= 1 && head <= total) || !more(head)) return null;
            let at = varint(buf, base, end) < 0 ? 0 : next, stop = base + head, body = head, n = 0, need = head;
            while (at < stop && n <= last) {
              const type = varint(buf, at, stop);
              if (!(type >= 0)) return null;
              at = next;
              const width = widthOf(type), keep = wanted.indexOf(n);
              types[n] = type; starts[n] = body;
              if (keep >= 0) need = Math.max(need, body + Math.min(width, most[keep] * 4));
              body += width;
              if (body > total) return null;
              n++;
            }
            if (!more(need)) return null;
            // A column added after the row was written is not in it.
            return wanted.map((c, i) => (c === null ? null : c === -1 ? id : c < n ? value(buf, types[c], base + starts[c], most[i], bytes) : null));
          },
        };
      }

      // Every row of the tree whose first page is `first`, in order: each(c) with where the row starts, just after
      // the picker has measured it. It says whether the row could be read.
      function walk(first, pick, each, keyed) {
        const seen = new Uint8Array(pages + 1), stack = [first], U = usable, INNER = keyed ? 2 : 5, LEAF = keyed ? 10 : 13;
        while (stack.length) {
          const page = stack.pop();
          // A table without row numbers has rows between its pages too: they wait on the stack, as -(where).
          if (page < 0) { const stop = pick.measure(-page, endOf(-page)); if (!stop || stop > endOf(-page) || !each(-page)) db.lost++; continue; }
          if (!(page >= 1 && page <= pages) || seen[page]) { db.damaged++; continue; }
          seen[page] = 1;
          const at = (page - 1) * size, h = page === 1 ? at + 100 : at, end = at + U, inner = b[h] === INNER, count = u16(b, h + 3), list = h + (inner ? 12 : 8);
          if ((!inner && b[h] !== LEAF) || list + count * 2 > end) { db.damaged++; continue; }
          if (inner) {
            stack.push(u32(b, h + 8));
            for (let i = count - 1; i >= 0; i--) {
              const c = at + u16(b, list + i * 2);
              if (c < list || c + 4 > end) { db.damaged++; continue; }
              if (keyed) stack.push(-(c + 4));
              stack.push(u32(b, c));
            }
            continue;
          }
          let room = U; // cells never share bytes, so together they fit in the page
          for (let i = 0; i < count; i++) {
            const c = at + u16(b, list + i * 2);
            if (c < list + count * 2 || c >= end) { db.lost++; continue; }
            const stop = pick.measure(c, end);
            if (!stop || stop > end || (room -= stop - c) < 0) { db.lost++; if (room < 0) break; continue; }
            if (!each(c)) db.lost++;
          }
        }
      }

      const placesOf = (names, columns) => columns.map((c) => { const i = names.list.indexOf(c.toLowerCase()); return i < 0 ? null : i === names.id ? -1 : names.order ? names.order.indexOf(i) : i; });
      // Rows of a table by name, each an array with the columns asked for, in the order asked.
      function rows(name, columns, fn, most, bytes) {
        const table = db.tables.get(name);
        if (!table) return;
        const names = columnsOf(table.sql), pick = picker(placesOf(names, columns), columns.map((c, i) => (most && most[i]) || FULL), names.keyed, bytes);
        walk(table.first, pick, () => { const row = pick.take(); if (row) fn(row); return !!row; }, names.keyed);
      }
      // Where every row of a table starts, so that any of them can be read later without the rest.
      function places(name) {
        const table = db.tables.get(name), at = [];
        if (!table) return { at, columns: [], row: () => null };
        const names = columnsOf(table.sql), was = [db.damaged, db.lost], pick = picker([], [], names.keyed);
        walk(table.first, pick, (c) => { at.push(c); return true; }, names.keyed);
        const lost = db.damaged - was[0] + db.lost - was[1];
        db.damaged = was[0]; db.lost = was[1];
        return { at, lost, columns: names.shown, some(columns, most) {
          const one = picker(placesOf(names, columns), columns.map(() => most), names.keyed, true);
          return (i) => { const c = at[i]; one.again(); return one.measure(c, endOf(c)) ? one.take() : null; };
        } };
      }
      const start = picker([0, 1, 3, 4], [16, 256, FULL, 65536], false);
      walk(1, start, () => {
        const row = start.take();
        if (!row) return false;
        const [type, name, first, sql] = row;
        if (type === "table" && typeof name === "string" && typeof first === "number" && first > 0) db.tables.set(name.toLowerCase(), { name, first, sql: String(sql || "") });
        return true;
      }, false);
      return db;
    }

    // The columns of a CREATE TABLE in order, and which one is the row's own number (INTEGER PRIMARY KEY). A
    // table WITHOUT ROWID is `keyed`: its key's columns come first in each row, and `order` has where each went.
    function columnsOf(sql) {
      const words = sql.match(/--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:[^"]+|"")*"?|'(?:[^']+|'')*'?|`(?:[^`]+|``)*`?|\[[^\]]*\]?|[(),]|[^\s(),"'`[]+/g) || [];
      const list = [], shown = [], parts = [], after = [];
      let deep = 0, part = [], done = false;
      for (const w of words) {
        if (w.startsWith("--") || w.startsWith("/*")) continue;
        if (done) { after.push(w.toUpperCase()); continue; }
        if (w === "(" && !deep++) continue;
        if (w === ")" && !--deep) { done = true; continue; }
        if (!deep) continue;
        if (w === "," && deep === 1) { parts.push(part); part = []; } else part.push(w);
      }
      if (part.length) parts.push(part);
      const plain = (w) => (/^["'`[]/.test(w) ? w.slice(1, -1).replace(/""/g, '"').replace(/``/g, "`") : w), bare = (w) => plain(w).toLowerCase();
      let id = -1, key = "", keys = [];
      const integers = [];
      for (const p of parts) {
        const says = p.map((w) => w.toUpperCase());
        if (/^(?:CONSTRAINT|PRIMARY|UNIQUE|CHECK|FOREIGN)$/.test(says[0])) {
          const k = says.indexOf("PRIMARY");
          if (k >= 0 && says[k + 1] === "KEY" && says[k + 2] === "(" && says[k + 4] === ")") key = bare(p[k + 3]);
          if (k >= 0 && says[k + 1] === "KEY") for (let i = k + 3; i < p.length && says[i] !== ")"; i++) if (says[i - 1] === "(" || says[i - 1] === ",") keys.push(bare(p[i]));
          continue;
        }
        const k = says.indexOf("PRIMARY");
        if (k > 0 && says[k + 1] === "KEY") keys = [bare(p[0])];
        if (says[1] === "INTEGER" && (!says[2] || /^(?:PRIMARY|NOT|NULL|UNIQUE|DEFAULT|CHECK|CONSTRAINT|REFERENCES|COLLATE)$/.test(says[2]))) {
          integers.push(bare(p[0]));
          if (k > 0 && says[k + 1] === "KEY" && says[k + 2] !== "DESC") id = list.length;
        }
        list.push(bare(p[0])); shown.push(plain(p[0]));
      }
      if (id < 0 && key && integers.includes(key)) id = list.indexOf(key);
      const keyed = after.join(" ").includes("WITHOUT ROWID");
      if (!keyed) return { list, shown, id, keyed, order: null };
      const first = [...new Set(keys.map((k) => list.indexOf(k)).filter((i) => i >= 0))];
      return { list, shown, id: -1, keyed, order: [...first, ...list.map((c, i) => i).filter((i) => !first.includes(i))] };
    }

    // ---- words
    const clip = (s, most) => { if (s.length <= most) return s; const c = s.charCodeAt(most - 1); return s.slice(0, c >= 0xd800 && c < 0xdc00 ? most - 1 : most); };
    const short = (s, most) => (s.length > most ? clip(s, most - 1) + "\u2026" : s);
    const tidy = (s) => (typeof s === "string" ? s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim() : "");
    const num = (v) => (typeof v === "number" ? v : 0);
    const str = (s) => (typeof s === "string" ? s : "");
    const count = (n) => String(n).replace(/\B(?=(?:\d{3})+$)/g, ",");
    const many = (n, one, more) => `${count(n)} ${n === 1 ? one : more}`;
    const capital = (s) => s.slice(0, 1).toUpperCase() + s.slice(1);
    const sizeOf = (v) => { const units = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0, x = v; while (x >= 1000 && i < units.length - 1) { x /= 1000; i++; } return (i ? x.toFixed(1) : String(x)) + " " + (x === 1 && !i ? "byte" : units[i]); };
    const hostOf = (url) => { const m = /^(?:blob:|view-source:)?[a-z][a-z0-9+.-]*:\/\/(?:[^/?#]*@)?(\[[^\]/?#]*\]|[^/?#:]+)/i.exec(url); return m ? m[1].toLowerCase() : ""; };
    const line = (title, url) => [short(tidy(title), 80), short(tidy(url), 200)].filter(Boolean).join(" \u00b7 ");
    const lasted = (s) => { s = Math.round(s); const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60); return h ? h + " h" + (m ? " " + m + " min" : "") : m ? m + " min" + (s % 60 ? " " + (s % 60) + " s" : "") : s + " s"; };
    const stamp = (t) => (t ? new Date(Math.floor(t) * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "");
    // Microseconds since `epoch` (in Unix seconds) as Unix seconds with their fraction, or 0 when it is no real time.
    function seconds(v, epoch) {
      let s = 0;
      if (typeof v === "bigint") s = Number(v / 1000000n) + epoch + Number(v % 1000000n) / 1e6;
      else if (typeof v === "number") s = Math.floor(v / 1e6) + epoch + (v % 1e6) / 1e6;
      return s > 315532800 && s < 4102444800 ? s : 0; // 1980 to 2100
    }

    // ---- what lets someone in: never shown
    // The words in a name that say its value is a secret, and the ends of a name written as one word.
    const HIDDEN = "(hidden)";
    const SECRETS = new Set(("token tokens code codes key keys password passwords passwd passphrase passcode pwd pass pw secret secrets sig sign signature session sessions sess sid auth authorization authorisation "
      + "credential credentials creds otp totp pin ticket assertion jwt bearer hmac hash csrf xsrf cookie cookies nonce verifier samlresponse samlrequest oauth").split(" "));
    const SECRET_END = /(?:tokens?|secret|passwords?|passwd|passphrase|passcode|authcode|invitecode|(?:api|access|secret|private|auth|session|user|account|license|licence|sas)keys?|sessionid|sessid|signature|credentials?|cookies?)$/;
    const isSecret = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[^A-Za-z0-9]+/).some((w) => SECRETS.has(w.toLowerCase())) || SECRET_END.test(name.toLowerCase().replace(/[^a-z0-9]/g, ""));
    // An address with the values of such names taken out: in its query, after its #, and in an address that is
    // itself a value (%3Ftoken%3D...). Also a password before an @, a signed token (eyJ...) anywhere, and the long
    // part of a link sent to reset a password or to confirm an account.
    const NAMED = /([?&#;]|%(?:25)*(?:3f|26|23|3b))((?:[^=&#;?%/]|%(?!(?:25)*(?:3[bdf]|2[36f]))){1,100})(=|%(?:25)*3d)/gi;
    const MAYBE = /:\/\/[^/?#]*@|eyJ|token|code|key|pass|pwd|pw|secret|sig|sess|sid|auth|cred|otp|pin|ticket|assertion|jwt|bearer|hmac|hash|csrf|xsrf|cookie|nonce|verif|saml|reset|magic|activat|confirm|invit/i;
    function hide(s) {
      if (!MAYBE.test(s)) return s; // most addresses: nothing in them to look closer at
      s = s.replace(/:\/\/([^/?#@:\s]{0,200}):[^/?#@\s]+@/g, "://$1:" + HIDDEN + "@").replace(/eyJ[\w-]{6,}\.[\w-]{6,}(?:\.[\w-]*)*/g, HIDDEN);
      s = s.replace(/(\/[^/?#]*(?:token|reset|magic|verif|activat|confirm|invit)[^/?#]*\/)([\w.~-]{16,})/gi, (all, before, part) => (/\d/.test(part) ? before + HIDDEN : all));
      let out = "", from = 0, m;
      NAMED.lastIndex = 0;
      while ((m = NAMED.exec(s))) {
        let name = m[2];
        try { name = decodeURIComponent(name); } catch (e) { /* a stray %: as it is */ }
        if (!isSecret(name)) continue;
        const at = NAMED.lastIndex, end = m[3] === "=" ? (m[1] === ";" ? /[;&#?/]/g : /[&#]/g) : /[&#]|%(?:25)*2[36]/gi;
        end.lastIndex = at;
        const stop = end.exec(s), to = stop ? stop.index : s.length;
        if (to > at) { out += s.slice(from, at) + HIDDEN; from = to; }
        NAMED.lastIndex = to;
      }
      return out + s.slice(from);
    }

    // The address of a page as it is shown, worked out once for each.
    const safe = (p) => (p.safe === undefined ? (p.safe = hide(p.url)) : p.safe);

    // ---- which browser a history is from
    // The folders each browser keeps its profiles in, in lower case: the last one, or the last two.
    const BROWSERS = {
      "google\\chrome": "Chrome", "google\\chrome beta": "Chrome Beta", "google\\chrome dev": "Chrome Dev", "google\\chrome sxs": "Chrome Canary", "google\\chrome for testing": "Chrome for Testing", chromium: "Chromium",
      "microsoft\\edge": "Edge", "microsoft\\edge beta": "Edge Beta", "microsoft\\edge dev": "Edge Dev", "microsoft\\edge sxs": "Edge Canary", "microsoft\\edge canary": "Edge Canary",
      "bravesoftware\\brave-browser": "Brave", "bravesoftware\\brave-browser-beta": "Brave Beta", "bravesoftware\\brave-browser-dev": "Brave Dev", "bravesoftware\\brave-browser-nightly": "Brave Nightly",
      "opera stable": "Opera", "opera gx stable": "Opera GX", "opera next": "Opera Beta", "opera developer": "Opera Developer", "opera air stable": "Opera Air", "opera crypto stable": "Opera Crypto", "opera neon": "Opera Neon",
      vivaldi: "Vivaldi", arc: "Arc", "yandex\\yandexbrowser": "Yandex Browser", yandexbrowser: "Yandex Browser", thorium: "Thorium", supermium: "Supermium", "perplexity\\comet": "Comet", comet: "Comet", dia: "Dia",
      "openai\\chatgpt atlas": "ChatGPT Atlas", "chatgpt atlas": "ChatGPT Atlas", "openai\\atlas": "ChatGPT Atlas", "avast software\\browser": "Avast Secure Browser", "avg\\browser": "AVG Secure Browser", "ccleaner browser": "CCleaner Browser",
      "coccoc\\browser": "C\u1ed1c C\u1ed1c", "naver\\naver whale": "Naver Whale", "comodo\\dragon": "Comodo Dragon", "epic privacy browser": "Epic", "wavesor software\\wavebrowser": "Wave Browser", wavebrowser: "Wave Browser",
      "mozilla\\firefox": "Firefox", "mozilla\\seamonkey": "SeaMonkey", librewolf: "LibreWolf", waterfox: "Waterfox", zen: "Zen", floorp: "Floorp", "moonchild productions\\pale moon": "Pale Moon", "pale moon": "Pale Moon",
      "moonchild productions\\basilisk": "Basilisk", "mullvad\\mullvadbrowser": "Mullvad Browser", thunderbird: "Thunderbird",
    };
    // { name, profile, said }: `said` is how a sentence says it. `name` is the folder's own when the browser is
    // not one of these, and "" when the path says nothing.
    function browserOf(where, kind) {
      const parts = (where.path || where.folder + "\\" + where.name).split(/[\\/]+/).filter(Boolean).slice(0, -1), low = parts.map((p) => p.toLowerCase());
      let name = "", at = -1, rest = [];
      if (kind === "firefox") {
        at = low.lastIndexOf("profiles");
        if (at >= 0) rest = parts.slice(at + 1);
        if (low.includes("torbrowser") || low.includes("tor browser")) { name = "Tor Browser"; rest = parts.slice(-1); }
      } else {
        const opera = low.lastIndexOf("opera software");
        at = Math.max(low.lastIndexOf("user data"), low.lastIndexOf("ebwebview"));
        if (at < 0 && opera >= 0 && opera + 1 < parts.length) at = opera + 2; // Opera has no folder between its own and the profile, which can be the same one
        if (at >= 0) rest = parts.slice(low[at] === "user data" || low[at] === "ebwebview" ? at + 1 : at);
      }
      if (!name && at > 0) {
        const own = low[at - 1], two = (low[at - 2] || "") + "\\" + own;
        name = BROWSERS[two] || (Object.hasOwn(BROWSERS, own) ? BROWSERS[own] : "");
        if (!name && !/^(?:local|locallow|roaming|appdata|temp|tmp|users|[a-z]:?)$/.test(own)) name = /^(?:browser|app|application|data|profile|desktop)$/.test(own) && at > 1 ? parts[at - 2] + " " + parts[at - 1] : parts[at - 1];
        if (low[at] === "ebwebview") name = (name || "a program") + " (its built-in Edge)";
      }
      // A Firefox profile's folder starts with eight random letters. Chrome keeps copies of a profile in Snapshots,
      // one for each version it was updated from.
      let profile = rest.length ? rest[rest.length - 1] : "";
      if (kind === "firefox") profile = (/^[a-z0-9]{8}\.(.+)$/i.exec(profile) || [0, profile])[1];
      else if (/^snapshots$/i.test(rest[0] || "") && rest.length > 2) profile += " (a copy from version " + rest[1] + ")";
      const said = name || (kind === "firefox" ? "a browser of the Firefox kind" : "a Chromium browser");
      return { name: name || (kind === "firefox" ? "Firefox kind" : "Chromium"), profile, said: said + (/^default(?:-release)?$|^$/i.test(profile) ? "" : ` (${profile})`), what: (name ? name + " history" : "History of " + said) + (profile ? `, profile ${profile}` : "") };
    }

    // ---- what was searched for
    // The search engines everybody knows, by their address: the site, the page of results and what holds the words.
    const ENGINES = [
      ["Google", /^(?:www\.|images\.|news\.|scholar\.|encrypted\.)?google\.(?:com?\.)?[a-z]{2,3}$/, /^\/(?:search|webhp|scholar)?$/, "q"], ["Bing", /^(?:[a-z]+\.)?bing\.com$/, /\/search$/, "q"], ["DuckDuckGo", /^(?:[a-z]+\.)?duckduckgo\.com$/, /^\/(?:html\/?|lite\/?)?$/, "q"],
      ["Yahoo", /(?:^|\.)search\.yahoo\.(?:com|co\.jp)$/, /^\/search/, "p"], ["Yandex", /^(?:www\.)?(?:yandex\.[a-z.]{2,6}|ya\.ru)$/, /^\/search/, "text"], ["Baidu", /^(?:www\.|m\.)?baidu\.com$/, /^\/s$/, "wd", "word"], ["Ecosia", /^(?:www\.)?ecosia\.org$/, /^\/(?:search|images|news|videos)/, "q"],
      ["Startpage", /^(?:[a-z0-9-]+\.)?startpage\.com$/, /^\/(?:do|sp)\//, "query", "q"], ["Brave Search", /^search\.brave\.com$/, /^\/(?:search|images|news|videos)/, "q"], ["Qwant", /^(?:www\.|lite\.)?qwant\.com$/, /^\/$/, "q"], ["Ask", /^(?:www\.)?ask\.com$/, /^\/web$/, "q"],
      ["AOL", /^search\.aol\.(?:com|co\.uk)$/, /^\/(?:aol\/)?search/, "q"], ["Kagi", /^(?:www\.)?kagi\.com$/, /^\/search$/, "q"], ["Mojeek", /^(?:www\.)?mojeek\.(?:com|co\.uk)$/, /^\/search$/, "q"], ["Naver", /^(?:m\.)?search\.naver\.com$/, /^\/search\.naver$/, "query"],
      ["Sogou", /^(?:www\.)?sogou\.com$/, /^\/web$/, "query"], ["Perplexity", /^(?:www\.)?perplexity\.ai$/, /^\/search/, "q"], ["YouTube", /^(?:www\.|m\.)?youtube\.com$/, /^\/results$/, "search_query"],
    ];
    const engineOf = (host) => { const e = host && ENGINES.find((one) => one[1].test(host)); return e ? e[0] : host; };
    // The words in the address of a page of results, or "".
    function searched(url, host) {
      const e = host && ENGINES.find((one) => one[1].test(host));
      if (!e) return "";
      const m = /^[a-z]+:\/\/[^/?#]*([^?#]*)(?:\?([^#]*))?/i.exec(url);
      if (!m || !m[2] || !e[2].test(m[1] || "/")) return "";
      for (const part of m[2].split("&")) {
        const cut = part.indexOf("=");
        if (cut < 1 || !e.includes(part.slice(0, cut), 3)) continue;
        const words = part.slice(cut + 1).replace(/\+/g, " ");
        try { return tidy(decodeURIComponent(words)); } catch (err) { return tidy(words); }
      }
      return "";
    }
    // Every search, oldest first. A page of results that is loaded again, gone back to, or opened again within five
    // minutes is the same search. `words(v)` gives the words searched for by the address of a visit.
    const AGAIN = 300;
    function searches(data, words, again) {
      const { V, pages } = data, found = [], latest = new Map(), met = new Set(), known = new Map();
      const see = (t, url, i) => {
        let k = known.get(url);
        if (k === undefined) { const p = pages.get(url) || NO_PAGE, own = words(url), term = own || searched(p.url, p.host); known.set(url, k = term ? { term, engine: engineOf(p.host), own: !!own } : null); }
        if (!k) return;
        met.add(url);
        const key = k.engine + "\n" + k.term.toLowerCase(), was = latest.get(key);
        if (was && (t - was.last <= AGAIN || (i >= 0 && again(V.how[i])))) { was.last = t; was.times++; return; }
        const s = { t, last: t, times: 1, term: k.term, engine: k.engine, own: k.own, url, visit: i };
        latest.set(key, s); found.push(s);
      };
      for (const i of data.order) see(V.t[i], V.url[i], i);
      // Words whose visit is gone: the address still says when it was last opened.
      for (const id of data.asked) { const p = pages.get(id); if (!met.has(id) && p && p.last) see(p.last, id, -1); }
      return found.sort((x, y) => x.t - y.t);
    }

    // ---- what a history holds, in one shape for both kinds
    // `V` is the visits, a list for each thing kept of them; `order` their places from the oldest to the newest.
    // `pages` has each address once. `sent` is where a visit came from: the number of another visit's row.
    const NO_PAGE = { url: "", title: "", host: "", count: 0, typed: 0, last: 0 };
    const MOST_URL = 8000;
    const empty = () => ({ records: 0, timeless: 0, synced: 0, V: { t: [], url: [], how: [], here: [], spent: [], row: [], sent: [] }, order: null, pages: new Map(), downloads: [], asked: [], searches: [], columns: {} });
    function inOrder(data) {
      const T = data.V.t, order = new Uint32Array(T.length);
      let n = 0;
      for (let i = 0; i < T.length; i++) if (T[i]) order[n++] = i; else data.timeless++;
      data.order = order.subarray(0, n).sort((x, y) => T[x] - T[y] || x - y);
    }
    function chromium(db) {
      const EPOCH = -11644473600, data = empty(), V = data.V, from = new Map();
      db.rows("visit_source", ["id", "source"], ([id, source]) => { from.set(id, source); });
      db.rows("visits", ["id", "url", "visit_time", "transition", "originator_cache_guid", "from_visit", "visit_duration"], ([id, url, time, how, guid, sent, spent]) => {
        data.records++;
        const source = from.get(id), here = guid || source === 0 ? 0 : source === undefined ? 1 : source; // 0: on another device, copied by sync
        if (!here) data.synced++;
        V.t.push(seconds(time, EPOCH)); V.url.push(url); V.how.push(num(how) >>> 0); V.here.push(here); V.row.push(num(id)); V.sent.push(num(sent)); V.spent.push(Math.max(0, num(spent)) / 1e6);
      }, [0, 0, 0, 0, 8, 0, 0]);
      const terms = new Map();
      db.rows("keyword_search_terms", ["url_id", "term"], ([url, term]) => { data.records++; term = tidy(term); if (term) terms.set(url, short(term, 500)); }, [0, 501]);
      db.rows("urls", ["id", "url", "title", "visit_count", "typed_count", "last_visit_time"], ([id, url, title, visits, typed, last]) => {
        data.records++;
        data.pages.set(id, { url: str(url), title: str(title), host: hostOf(str(url)), count: num(visits), typed: num(typed), last: seconds(last, EPOCH) });
      }, [0, MOST_URL, 1000, 0, 0, 0]);
      const chains = new Map();
      db.rows("downloads_url_chains", ["id", "chain_index", "url"], ([id, i, url]) => {
        data.records++;
        if (typeof url !== "string") return;
        if (!chains.has(id)) chains.set(id, []);
        chains.get(id).push([num(i), url]);
      }, [0, 0, MOST_URL]);
      const COLUMNS = ["id", "target_path", "current_path", "start_time", "end_time", "received_bytes", "total_bytes", "state", "danger_type", "tab_url", "referrer", "mime_type", "interrupt_reason", "opened", "last_access_time", "by_ext_name", "site_url", "tab_referrer_url", "hash"];
      db.rows("downloads", COLUMNS, ([id, target, current, start, end, received, all, state, danger, tab, referrer, mime, why, opened, accessed, extension, site, before, hash]) => {
        data.records++;
        const got = num(received), total = num(all);
        data.downloads.push({ t: Math.floor(seconds(start, EPOCH) || seconds(end, EPOCH)), end: seconds(end, EPOCH), row: id, path: str(target) || str(current), temp: str(current), chain: (chains.get(id) || []).sort((x, y) => x[0] - y[0]).map((c) => c[1]),
          page: str(tab), referrer: str(referrer), site: str(site), before: str(before), got, total, part: state !== 1 && got >= 0 && total > got, state: num(state), danger: danger, why: num(why), opened: opened === 1, accessed: seconds(accessed, EPOCH), mime: str(mime), extension: str(extension),
          sum: hash && hash.size === 32 ? [...hash.start].map((c) => c.toString(16).padStart(2, "0")).join("") : "", warning: [DANGER[danger], num(why) === 7 && "flagged as infected by the virus scanner"].filter(Boolean).join(", ") });
      }, [0, FULL, FULL, 0, 0, 0, 0, 0, 0, MOST_URL, MOST_URL, 100, 0, 0, 0, 200, MOST_URL, MOST_URL, 0], true);
      inOrder(data);
      data.asked = [...terms.keys()];
      // 8 is a page loaded again (or a tab brought back), 0x01000000 the back and forward buttons.
      data.searches = searches(data, (url) => terms.get(url) || "", (how) => (how & 255) === 8 || (how & 0x01000000) !== 0);
      return data;
    }
    // file:///C:/Users/j.example/a%20b.zip as Windows writes it.
    function fromFileUrl(uri) {
      if (!/^file:/i.test(uri)) return uri;
      let s = uri.slice(5);
      try { s = decodeURIComponent(s); } catch (e) { /* a stray %: as it is */ }
      const local = /^\/{0,3}([a-z]:.*)$/i.exec(s);
      return local ? local[1].replace(/\//g, "\\") : /^\/\/(?:\/\/\/?)?[^/]/.test(s) ? "\\\\" + s.replace(/^\/+/, "").replace(/\//g, "\\") : s.replace(/^\/\/(?=\/)/, "");
    }
    function firefox(db) {
      const data = empty(), V = data.V;
      db.rows("moz_historyvisits", ["id", "place_id", "visit_date", "visit_type", "from_visit"], ([id, place, time, how, sent]) => {
        data.records++;
        V.t.push(seconds(time, 0)); V.url.push(place); V.how.push(num(how)); V.here.push(1); V.row.push(num(id)); V.sent.push(num(sent)); V.spent.push(0);
      });
      const names = new Map(), saved = new Map();
      db.rows("moz_anno_attributes", ["id", "name"], ([id, name]) => { data.records++; if (/^downloads\/(?:destinationFileURI|metaData)$/.test(name)) names.set(id, name.slice(10)); }, [0, 100]);
      if (names.size) db.rows("moz_annos", ["place_id", "anno_attribute_id", "content", "dateAdded", "lastModified"], ([place, kind, content, added, changed]) => {
        data.records++;
        const name = names.get(kind);
        if (!name || typeof content !== "string") return;
        const d = saved.get(place) || {};
        saved.set(place, d);
        d[name] = content;
        if (name === "destinationFileURI") d.t = seconds(added, 0) || seconds(changed, 0);
      });
      db.rows("moz_places", ["id", "url", "title", "visit_count", "typed", "last_visit_date"], ([id, url, title, visits, typed, last]) => {
        data.records++;
        data.pages.set(id, { url: str(url), title: str(title), host: hostOf(str(url)), count: num(visits), typed: num(typed), last: seconds(last, 0) });
      }, [0, MOST_URL, 1000, 0, 0, 0]);
      for (const [place, d] of saved) {
        let meta = null;
        try { meta = JSON.parse(d.metaData); } catch (e) { /* none, or cut short */ }
        if (!meta || typeof meta !== "object") meta = {};
        const end = typeof meta.endTime === "number" ? seconds(meta.endTime * 1000, 0) : 0, size = typeof meta.fileSize === "number" && meta.fileSize >= 0 ? meta.fileSize : -1, state = meta.state;
        data.downloads.push({ t: Math.floor(d.t || end), end, row: place, path: fromFileUrl(d.destinationFileURI || ""), chain: [(data.pages.get(place) || NO_PAGE).url].filter(Boolean), page: "", referrer: "", got: size, total: size, state, gone: meta.deleted === true,
          warning: [(state === 8 || meta.reputationCheckVerdict) && DANGER[1], state === 6 && "blocked by parental controls"].filter(Boolean).join(", ") });
      }
      inOrder(data);
      data.searches = searches(data, () => "", (how) => how === 9);
      return data;
    }
    // What to say of a download's end, in each browser's own numbers.
    const ENDED = { chromium: { 0: "Still going", 1: "Yes", 2: "No, cancelled", 3: "No, broken off", 4: "No, broken off" }, firefox: { 0: "Still going", 1: "Yes", 2: "No, it failed", 3: "No, cancelled", 4: "No, paused", 6: "No, blocked", 8: "No, blocked" } };

    // ---- for the page
    const NOT_THERE = "The address of this page could not be read", ELSEWHERE = " (on another device, copied by sync)";
    function read(bytes, given) {
      const where = placeOf(given), db = database(bytes);
      if (!db) return null;
      const kind = kindOf(db, where);
      if (!kind) return null;
      const fox = kind === "firefox", data = fox ? firefox(db) : chromium(db), { V, order, pages } = data, who = where.user, own = browserOf(where, kind), notes = [], file = fox ? "places.sqlite" : "History";
      const out = { what: own.what, records: data.records }, mark = { browser: own.name, profile: own.profile };
      if (order.length) { out.from = Math.floor(V.t[order[0]]); out.to = Math.floor(V.t[order[order.length - 1]]); }
      const newest = (list, most, one, more) => { if (list.length <= most) return list; notes.push(`Only the newest ${count(most)} ${more} are shown. ${many(list.length - most, "older one was", "older ones were")} left out.`); return list.slice(-most); };

      const visits = Array.from(newest(order, KEEP, "visit", "visits"), (i) => {
        const p = pages.get(V.url[i]) || NO_PAGE, how = V.how[i];
        // A page a typed address sent the browser on to is marked typed too, but nobody typed it.
        const typed = fox ? how === 2 : (how & 255) === 1 && how < 0x40000000;
        return { t: Math.floor(V.t[i]), kind: "visit", what: typed ? "Typed an address" : fox && how === 7 ? "Followed a download link" : "Visited a page", who, detail: (line(hide(p.title), safe(p)) || NOT_THERE) + (V.here[i] ? "" : ELSEWHERE), from: fox ? "places.sqlite, moz_historyvisits" : "History, visits", host: p.host, ...mark };
      });
      if (data.timeless) notes.push(`${many(data.timeless, "visit has", "visits have")} no usable time and ${data.timeless === 1 ? "is" : "are"} not shown.`);

      const dated = data.downloads.filter((d) => d.t).sort((x, y) => x.t - y.t), timeless = data.downloads.length - dated.length;
      const downloads = newest(dated, KEEP_FEW, "download", "downloads").map((d) => {
        const url = d.chain.length ? d.chain[d.chain.length - 1] : "", page = d.page || d.referrer || "", host = hostOf(url) || hostOf(page);
        const size = d.part ? `${sizeOf(d.got)} of ${sizeOf(d.total)}` : fox ? d.got >= 0 && sizeOf(d.got) : d.got > 0 || d.total > 0 ? sizeOf(d.got > 0 ? d.got : d.total) : "";
        const e = { t: d.t, kind: "download", what: "Downloaded a file", who, path: d.path,
          detail: capital([host && "From " + host, size, "in " + own.said, fox && d.state === undefined ? "with no record that it finished" : d.state !== 1 && "not finished", d.warning, d.gone && "deleted since"].filter(Boolean).join(", ")),
          from: fox ? "places.sqlite, moz_annos" : "History, downloads", url: short(hide(url), 300), host, ...mark };
        if (page && page !== url) e.page = short(hide(page), 300);
        if (d.mime) e.mime = d.mime;
        return e;
      });
      if (timeless) notes.push(`${many(timeless, "download has", "downloads have")} no usable time and ${timeless === 1 ? "is" : "are"} not shown.`);

      const asked = newest(data.searches, KEEP_FEW, "search", "searches").map((s) => ({ t: Math.floor(s.t), kind: "search", what: "Searched the web", who, detail: `${short(s.term, 200)} \u00b7 ${s.engine}, in ${own.said}` + (s.visit < 0 || V.here[s.visit] ? "" : ELSEWHERE),
        from: file + (s.own ? ", keyword_search_terms" : fox ? ", moz_places" : ", urls"), term: short(s.term, 500), engine: s.engine, host: (pages.get(s.url) || NO_PAGE).host, ...mark }));
      if (asked.length) {
        const rows = [...new Set([...data.searches].reverse().map((s) => s.term))];
        if (rows.length > LISTED) notes.push(`Only the newest ${LISTED} of ${count(rows.length)} searches are listed.`);
        out.lists = [{ title: "Searched for, in " + own.said, who, from: file + (fox ? ", moz_places" : ", keyword_search_terms and urls"), t: asked[asked.length - 1].t, rows: rows.slice(0, LISTED) }];
      }
      out.events = downloads.concat(visits, asked).sort((x, y) => x.t - y.t);
      notes.push(...notesOn(db, data, kind));
      if (notes.length) out.notes = notes;
      return out;
    }

    const placeOf = (given) => { const g = given || {}; return { path: String(g.path || ""), folder: String(g.folder || ""), name: String(g.name || ""), user: String(g.user || "") }; };
    // Which kind of history it is, or "" for some other database, or one with secrets in it.
    function kindOf(db, where) {
      const has = (name) => db.tables.has(name), columns = (name) => (has(name) ? columnsOf(db.tables.get(name).sql).list : []);
      if (NEVER.some(has)) return "";
      const kind = has("moz_historyvisits") || has("moz_places") ? "firefox" : (has("urls") && columns("visits").includes("visit_time") && columns("visits").includes("transition")) || (has("downloads") && has("downloads_url_chains")) ? "chromium" : "";
      if (!kind && (db.damaged || db.lost) && /^(?:history|places\.sqlite)$/i.test(where.name)) throw new Error("This browser history is damaged: its list of tables cannot be read.");
      return kind;
    }
    // What a person should know of the file itself.
    function notesOn(db, data, kind) {
      const notes = [], absent = kind ? WANTED[kind].filter((name) => !db.tables.has(name)) : [];
      if (data && data.synced) notes.push(`${many(data.synced, "visit was", "visits were")} made on another device signed in to the same account and copied here. ${data.synced === 1 ? "It says" : "They say"} so.`);
      if (absent.length) notes.push(`These tables are missing from the file, so what they hold is not shown: ${absent.join(", ")}.`);
      if (db.wal) notes.push("The browser keeps its latest changes in a separate file beside this one (its name ends in -wal), and that file is not read. The newest visits and downloads may be missing.");
      if (db.short) notes.push("The file is cut short, so some of its rows are missing.");
      if (db.damaged || db.lost) notes.push(`Damage was found and skipped: ${[db.damaged && many(db.damaged, "page", "pages"), db.lost && many(db.lost, "row", "rows")].filter(Boolean).join(" and ")} could not be read.`);
      return notes;
    }

    // ---- opening the file: see "Opening one file" in README.md
    const MOST_ROWS = 1000, MOST_CELL = 300, MOST_MORE = 10000, MOST_SITES = 60, MOST_BRANCHES = 2000;
    const fact = (label, value) => ({ label, value: typeof value === "string" ? short(value, MOST_MORE) : value });
    const facts = (...pairs) => pairs.filter((p) => p && p[1] !== "" && p[1] !== null && p[1] !== undefined && p[1] !== false).map((p) => fact(p[0], p[1]));
    // Nothing first, then numbers, then words, so a column with some of each still has an order.
    const rank = (v) => (v === null || v === undefined ? 0 : typeof v === "string" ? 2 : 1);
    const compare = (x, y) => (rank(x) - rank(y)) || (x < y ? -1 : x > y ? 1 : 0);

    // Rows that can be searched, filtered, sorted by any column and given a page at a time. `n` is how many there
    // are. A column has `show(i)`, what the cell of row i holds, and `by(i)` when it is sorted by something else.
    // `has(q)` gives the test for the words looked for, `time(i)` a row's time, `more(i)` the rest of the row, `at(i)` where a click on it leads. The
    // order by a column is worked out once, and the last answer is kept, so the next page of it costs nothing. With no
    // `first`, the rows start in the order they are stored.
    const STORED = { id: "" };
    function grid(g) {
      const orders = new Map(), values = new Map();
      let asked = "", found = null;
      function orderBy(c) {
        if (!orders.has(c.id)) {
          const by = c === STORED ? () => 0 : c.by || ((i) => { const v = c.show(i); return typeof v === "string" ? v.toLowerCase() : v; }), keys = new Array(g.n), order = new Uint32Array(g.n);
          for (let i = 0; i < g.n; i++) { keys[i] = by(i); order[i] = i; }
          orders.set(c.id, order.sort((x, y) => compare(keys[x], keys[y]) || x - y));
        }
        return orders.get(c.id);
      }
      const options = (f) => {
        if (!values.has(f.id)) {
          const n = new Map();
          for (let i = 0; i < g.n; i++) { const v = f.of(i); if (v !== "") n.set(v, (n.get(v) || 0) + 1); }
          values.set(f.id, [...n].sort((x, y) => y[1] - x[1] || compare(x[0], y[0])).slice(0, f.most || MOST_SITES).map(([value, many]) => ({ value, label: value, n: many })));
        }
        return values.get(f.id);
      };
      return (ask) => {
        const picked = g.columns.find((one) => one.id === ask.sort), c = picked || g.columns.find((one) => one.id === g.first) || STORED, desc = picked ? ask.desc : c !== STORED;
        const chosen = (g.filters || []).map((f) => [f, ask.filters[f.id] || []]).filter(([, list]) => list.length), [from, to] = g.time ? [ask.filters.from, ask.filters.to].map((v) => (v && v.length && isFinite(v[0]) ? Number(v[0]) : null)) : [null, null];
        const key = JSON.stringify([c.id, desc, ask.q, from, to, chosen.map(([f, list]) => [f.id, list])]);
        if (key !== asked) {
          const order = orderBy(c), has = ask.q ? g.has(ask.q.toLowerCase()) : null, sets = chosen.map(([f, list]) => [f.of, new Set(list)]), all = !has && !sets.length && from === null && to === null;
          const kept = new Uint32Array(g.n);
          let n = 0;
          for (let k = 0; k < g.n; k++) {
            const i = order[desc ? g.n - 1 - k : k];
            if (!all) {
              if (from !== null || to !== null) { const t = g.time(i); if (!t || (from !== null && t < from) || (to !== null && t > to)) continue; }
              if (!sets.every(([of, set]) => set.has(of(i))) || (has && !has(i))) continue;
            }
            kept[n++] = i;
          }
          found = kept.subarray(0, n); asked = key;
        }
        const filters = (g.filters || []).map((f) => ({ id: f.id, label: f.label, options: options(f) })).filter((f) => f.options.length);
        return { unit: g.unit || "rows", sort: c.id, desc, columns: g.columns.map(({ id, label, type }) => ({ id, label, type })), total: found.length, filters,
          rows: Array.from(found.subarray(ask.offset, ask.offset + ask.limit), (i) => ({ cells: g.columns.map((one) => { const v = one.show(i); return typeof v === "string" ? short(v, MOST_CELL) : v; }), more: g.more(i), ...(g.at ? { at: g.at(i) } : {}) })) };
      };
    }

    // How a page was reached, from Chrome's transition (core kind in the low byte, the rest flags) and Firefox's visit_type.
    const REACHED = { chromium: { 0: "Followed a link", 1: "Typed in the address bar", 2: "From a bookmark or a suggestion", 3: "Loaded inside another page", 4: "Opened inside another page", 5: "Searched from the address bar", 6: "Opened by the browser itself", 7: "Sent a form",
      8: "Loaded again, or a tab brought back", 9: "Searched with a site's own search", 10: "Searched with a site's own search" },
      firefox: { 1: "Followed a link", 2: "Typed in the address bar", 3: "From a bookmark", 4: "Loaded inside another page", 5: "Sent on by another address", 6: "Sent on by another address", 7: "Followed a download link", 8: "Opened inside another page", 9: "Loaded again" } };
    const reached = (kind, how) => (kind === "chromium" ? (how >= 0x40000000 ? "Sent on by another address" : how & 0x01000000 ? "Back or forward button" : REACHED.chromium[how & 255]) : REACHED.firefox[how]) || "Not known (" + (kind === "chromium" ? how & 255 : how) + ")";
    const COPIED = { 0: "Made on another device and copied here by sync", 2: "Added by an extension", 3: "Brought in from Firefox", 4: "Brought in from Internet Explorer", 5: "Brought in from Safari" };
    const WHY = { 1: "The file could not be written", 2: "Writing the file was not allowed", 3: "The disk was full", 7: "The virus scanner found it infected", 11: "Windows' rules blocked it", 12: "The virus scan failed", 20: "The network failed", 21: "The network took too long", 22: "The network was lost", 23: "The server went away",
      30: "The server failed", 33: "The server no longer had it", 34: "The server wanted a sign-in", 35: "The server's certificate was wrong", 36: "The server refused", 37: "The server could not be reached", 40: "The person cancelled it", 41: "The browser was closed", 50: "The browser stopped suddenly" };
    // The site a page belongs to. A browser's own pages and files on the disk have no site, and are put together.
    const siteOf = (url, host) => (/^(?:chrome|edge|brave|opera|vivaldi|about|devtools|chrome-search|chrome-untrusted|edge-untrusted|resource|moz-extension|chrome-extension|extension):/i.test(url) ? "(the browser's own pages and extensions)" : /^file:/i.test(url) ? "(files on this computer)" : host || (url ? "(no site)" : "(not known)"));

    function look(bytes, given) {
      const where = placeOf(given), db = database(bytes);
      if (!db) return null;
      const kind = kindOf(db, where);
      if (NEVER.some((name) => db.tables.has(name)) || (!kind && !db.tables.size)) return null;
      const data = kind === "firefox" ? firefox(db) : kind ? chromium(db) : null, own = kind ? browserOf(where, kind) : null, title = own ? own.what : "SQLite database", views = new Map(), notes = notesOn(db, data, kind);
      const file = kind === "firefox" ? "places.sqlite" : "History", pageOf = (id) => data.pages.get(id) || NO_PAGE;
      // Worked out for an address when first needed: its site, and what is searched.
      const site = (p) => (p.site === undefined ? (p.site = siteOf(p.url, p.host)) : p.site);
      const words = (p) => (p.words === undefined ? (p.words = (safe(p) + "\n" + hide(tidy(p.title))).toLowerCase()) : p.words);
      const time = (t) => Math.floor(t || 0);

      // ---- pages
      function pagesView() {
        const { V, order } = data, n = V.t.length, chrome = kind === "chromium", rowAt = new Map();
        for (let i = 0; i < n; i++) rowAt.set(V.row[i], i);
        const at = (i) => pageOf(V.url[i]), came = (i) => { const j = V.sent[i] ? rowAt.get(V.sent[i]) : undefined; return j === undefined ? "" : safe(at(j)); };
        const front = new Map(), before = new Map();
        if (chrome) {
          db.rows("context_annotations", ["visit_id", "total_foreground_duration"], ([id, spent]) => { if (num(spent) > 0) front.set(id, spent / 1e6); });
          db.rows("visits", ["id", "external_referrer_url"], ([id, url]) => { if (str(url)) before.set(id, url); }, [0, MOST_URL]);
        }
        return grid({ n, unit: "visits", first: "t", time: (i) => time(V.t[i]),
          columns: [{ id: "t", label: "When", type: "time", show: (i) => time(V.t[i]), by: (i) => V.t[i] }, { id: "title", label: "Title", type: "text", show: (i) => hide(tidy(at(i).title)) }, { id: "url", label: "Address", type: "text", show: (i) => safe(at(i)) || NOT_THERE },
            { id: "how", label: "How it was reached", type: "text", show: (i) => reached(kind, V.how[i]) }, { id: "count", label: "Visits", type: "number", show: (i) => at(i).count },
            ...(chrome ? [{ id: "spent", label: "Time spent", type: "text", show: (i) => (V.spent[i] >= 1 ? lasted(V.spent[i]) : ""), by: (i) => V.spent[i] }] : [])],
          has: (q) => { const met = new Map(); return (i) => { const id = V.url[i]; let yes = met.get(id); if (yes === undefined) met.set(id, yes = words(at(i)).includes(q)); return yes; }; },
          filters: [{ id: "site", label: "Site", of: (i) => site(at(i)) }, { id: "how", label: "How it was reached", of: (i) => reached(kind, V.how[i]) }],
          more: (i) => { const p = at(i); return facts(["Address", safe(p) || NOT_THERE], ["Title", hide(tidy(p.title))], ["Came from", came(i)], ["Sent here by", hide(before.get(V.row[i]) || "")], ["Site", site(p)], ["Copied", COPIED[V.here[i]]],
            ["In front of the person for", front.has(V.row[i]) && lasted(front.get(V.row[i]))], ["Visits to this address", count(p.count) + (chrome ? `, ${count(p.typed)} of them typed` : p.typed ? ", typed at least once" : "")], ["Last visited", stamp(p.last)], ["Read from", `${file}, ${chrome ? "visits" : "moz_historyvisits"}, row ${V.row[i]}`]); } });
      }
      // ---- downloads
      function downloadsView() {
        const D = data.downloads, ended = (d) => (d.state === undefined ? "Not recorded" : ENDED[kind][d.state] || `Not known (${d.state})`), last = (d) => (d.chain.length ? d.chain[d.chain.length - 1] : ""), source = (d) => { const url = last(d) || d.page || d.referrer; return siteOf(url, hostOf(url)); };
        const hay = D.map((d) => [d.path, d.temp || "", hide(tidy(d.page)), hide(tidy(d.referrer)), ...d.chain.map((url) => hide(tidy(url)))].join("\n").toLowerCase()), from = D.map(source), size = (d) => Math.max(0, d.part ? d.got : d.got > 0 ? d.got : d.total);
        return grid({ n: D.length, unit: "downloads", first: "t", time: (i) => D[i].t,
          columns: [{ id: "t", label: "When", type: "time", show: (i) => D[i].t }, { id: "file", label: "File", type: "path", show: (i) => D[i].path }, { id: "site", label: "From", type: "text", show: (i) => from[i] }, { id: "size", label: "Size", type: "size", show: (i) => size(D[i]) },
            { id: "ended", label: "Finished", type: "text", show: (i) => ended(D[i]) }, { id: "warning", label: "Warning", type: "text", show: (i) => capital(D[i].warning) }],
          has: (q) => (i) => hay[i].includes(q),
          filters: [{ id: "site", label: "Site", of: (i) => from[i] }, { id: "ended", label: "Finished", of: (i) => ended(D[i]) }, { id: "warning", label: "Warning", of: (i) => capital(D[i].warning) }],
          more: (i) => { const d = D[i], chain = d.chain.map((url) => hide(tidy(url))); return facts(["Saved as", d.path], d.temp && d.temp !== d.path && ["Kept until it finished as", d.temp], ["Address of the file", chain[chain.length - 1]],
            chain.length > 1 && ["Every address it went through, first to last", chain.map((url, k) => `${k + 1}. ${url}`).join("\n")], ["Page it was on", hide(tidy(d.page))], ["Page that led to it (referrer)", hide(tidy(d.referrer))], ["Page before that", hide(tidy(d.before || ""))], ["Kind of file", d.mime],
            ["Finished", ended(d) + (d.end ? ", " + stamp(d.end) : "")], d.part && ["Received", `${sizeOf(d.got)} of ${sizeOf(d.total)}`], d.why > 0 && ["Why it stopped", WHY[d.why] || "Reason number " + d.why], ["Warning", capital(d.warning)], kind === "chromium" && ["Opened from the browser", d.opened ? "Yes" : "No"],
            ["Last opened from the browser", stamp(d.accessed)], ["SHA-256 of the file", d.sum], ["Started by the extension", d.extension], d.gone && ["Since then", "The file was deleted"], ["Read from", `${file}, ${kind === "chromium" ? "downloads, row " : "moz_annos, place_id "}${d.row}`]); } });
      }
      // ---- searches
      function searchesView() {
        const S = data.searches;
        return grid({ n: S.length, unit: "searches", first: "t", time: (i) => time(S[i].t),
          columns: [{ id: "t", label: "When", type: "time", show: (i) => time(S[i].t), by: (i) => S[i].t }, { id: "term", label: "Searched for", type: "text", show: (i) => S[i].term }, { id: "engine", label: "Search engine", type: "text", show: (i) => S[i].engine }, { id: "times", label: "Times opened", type: "number", show: (i) => S[i].times }],
          has: (q) => (i) => S[i].term.toLowerCase().includes(q) || words(pageOf(S[i].url)).includes(q),
          filters: [{ id: "engine", label: "Search engine", of: (i) => S[i].engine }],
          more: (i) => { const s = S[i]; return facts(["Searched for", s.term], ["Search engine", s.engine], ["Address of the results", safe(pageOf(s.url))], s.times > 1 && ["Last opened again", stamp(s.last)], s.visit >= 0 && ["How it was reached", reached(kind, data.V.how[s.visit])], ["Copied", s.visit >= 0 && COPIED[data.V.here[s.visit]]],
            s.visit < 0 && ["When", "The visit itself is gone, so this is when the address was last opened"], ["Read from", file + (s.own ? ", keyword_search_terms" : kind === "firefox" ? ", moz_places" : ", urls")]); } });
      }
      // ---- sites
      function sites() {
        const met = new Map(), { V } = data;
        for (let i = 0; i < V.t.length; i++) {
          const p = pageOf(V.url[i]), name = site(p), t = time(V.t[i]);
          let s = met.get(name);
          if (!s) met.set(name, s = { name, n: 0, first: 0, last: 0, typed: 0, pages: new Set(), saved: 0 });
          s.n++; s.pages.add(V.url[i]);
          if (kind === "chromium" ? (V.how[i] & 255) === 1 && V.how[i] < 0x40000000 : V.how[i] === 2) s.typed++;
          if (t && (!s.first || t < s.first)) s.first = t;
          if (t > s.last) s.last = t;
        }
        for (const d of data.downloads) for (const name of new Set([...d.chain, d.page].filter(Boolean).map((url) => siteOf(url, hostOf(url))))) if (met.has(name)) met.get(name).saved++;
        return [...met.values()];
      }
      function sitesView() {
        const S = views.get("site list");
        return grid({ n: S.length, unit: "sites", first: "n", time: (i) => S[i].last, at: (i) => "sites/" + S[i].name,
          columns: [{ id: "site", label: "Site", type: "text", show: (i) => S[i].name }, { id: "n", label: "Visits", type: "number", show: (i) => S[i].n }, { id: "first", label: "First", type: "time", show: (i) => S[i].first }, { id: "last", label: "Last", type: "time", show: (i) => S[i].last }],
          has: (q) => (i) => S[i].name.toLowerCase().includes(q),
          more: (i) => { const s = S[i], top = [...s.pages].map(pageOf).sort((x, y) => y.count - x.count).slice(0, 5).map((p) => short(safe(p), 300)).filter(Boolean); return facts(["Different addresses", count(s.pages.size)], ["Typed in the address bar", many(s.typed, "time", "times")], ["Downloads from it", s.saved ? count(s.saved) : ""], ["Addresses opened most", top.join("\n")]); } });
      }
      // ---- any table, as it is
      const shut = [], tables = [...db.tables].filter(([key, t]) => { const no = isSecret(t.name); if (no) shut.push(t.name); return !no && !/^sqlite_stat/.test(key); }).map(([key]) => key);
      const placed = (key) => { const id = "at " + key; if (!views.has(id)) views.set(id, db.places(key)); return views.get(id); };
      const inside = (s) => (/^\s*[[{]/.test(s) ? s.replace(/("((?:[^"\\]|\\.){1,80})"\s*:\s*)"(?:[^"\\]|\\.)*"?/g, (all, before, name) => (isSecret(name) ? before + '"' + HIDDEN + '"' : all)) : s);
      const columnTime = (name, v) => (/time|date|added|modified|visit/i.test(name) && (typeof v === "bigint" || typeof v === "number") ? seconds(v, v > 6e15 ? -11644473600 : 0) : 0);
      function tableView(key) {
        const table = placed(key), names = table.columns, n = table.at.length, low = names.map((c) => c.toLowerCase()), secret = names.map((c) => isSecret(c) && !/^hash$/i.test(c)), named = low.includes("value") ? ["key", "name"].map((c) => low.indexOf(c)).find((i) => i >= 0) : undefined;
        if (named !== undefined) secret[named] = false; // "key" beside "value" is the name of a setting
        // A value as it is shown: words with nothing secret left in them, bytes only by how many there are.
        const shown = (row, c) => {
          const v = row[c];
          if (v === null || v === undefined) return "";
          if (typeof v === "number" || typeof v === "bigint") return String(v);
          if (secret[c] || (named !== undefined && low[c] === "value" && isSecret(str(row[named])))) return v === "" ? "" : HIDDEN;
          if (typeof v !== "string") return `(${many(v.size, "byte", "bytes")})`;
          return /[\u0000-\u0008\u000e-\u001f\ufffd]/.test(v) ? `(${many(v.length, "character", "characters")}, not words)` : inside(hide(v));
        };
        const full = table.some(names, 100000), brief = table.some(names, MOST_CELL + 1), none = names.map(() => null);
        let held = -1, cells = none;
        const cellsOf = (i) => { if (held !== i) { const row = brief(i) || none; cells = names.map((_, c) => shown(row, c)); held = i; } return cells; };
        return grid({ n, first: "", columns: names.map((name, c) => {
          const pair = named !== undefined && low[c] === "value" ? [name, names[named]] : [name], one = table.some(pair, 1000);
          return { id: name, label: name, type: "text", show: (i) => cellsOf(i)[c], by: (i) => { const row = one(i); if (!row) return null; const v = row[0]; return typeof v === "number" || typeof v === "bigint" ? v : v === null ? null : secret[c] || pair[1] ? shown(brief(i) || none, c) : typeof v === "string" ? hide(v).toLowerCase() : v.size; } };
        }), has: (q) => (i) => { const row = full(i); return !!row && names.some((_, c) => shown(row, c).toLowerCase().includes(q)); },
        more: (i) => { const row = full(i) || none; return names.flatMap((name, c) => { const v = shown(row, c), t = columnTime(name, row[c]); return v === "" ? [] : [fact(name, v), ...(t ? [fact(name + ", as a date", stamp(t))] : [])]; }); } });
      }

      const TOP = { pages: ["Pages visited", pagesView], downloads: ["Downloads", downloadsView], searches: ["Searches", searchesView], sites: ["Sites", sitesView] };
      if (data) views.set("site list", sites());
      const open = (at) => { if (!views.has(at)) views.set(at, at.startsWith("tables/") ? tableView(at.slice(7)) : TOP[at][1]()); return views.get(at); };
      const branch = (at, name, n, one, more, t) => ({ at, name, note: many(n, one, more), t: t || 0 });
      const branches = () => {
        const { V, order } = data, S = data.searches;
        return [branch("pages", TOP.pages[0], V.t.length, "visit", "visits", order.length ? time(V.t[order[order.length - 1]]) : 0), branch("downloads", TOP.downloads[0], data.downloads.length, "file", "files", data.downloads.reduce((t, d) => Math.max(t, d.t), 0)),
          branch("searches", TOP.searches[0], S.length, "search", "searches", S.length ? time(S[S.length - 1].t) : 0), branch("sites", TOP.sites[0], views.get("site list").length, "site", "sites"), branch("tables", "Tables", tables.length, "table", "tables")];
      };
      const inTables = () => tables.slice(0, MOST_BRANCHES).map((key) => branch("tables/" + key, db.tables.get(key).name, placed(key).at.length, "row", "rows"));
      const kept = shut.length ? [`Not shown, because their names say they hold something secret: ${shut.join(", ")}.`] : [];

      return { view(asking) {
        const a = asking || {}, given = a.filters && typeof a.filters === "object" ? a.filters : {}, filters = {};
        for (const id of Object.keys(given)) { const v = given[id]; filters[id] = (Array.isArray(v) ? v : v === null || v === undefined || v === "" ? [] : [v]).map(String); }
        const whole = (v, usual) => (Number.isFinite(Number(v)) && v !== null && v !== "" && v !== undefined ? Math.max(0, Math.floor(Number(v))) : usual);
        const ask = { q: tidy(a.q), filters, sort: String(a.sort || ""), desc: a.desc !== false, offset: whole(a.offset, 0), limit: Math.min(MOST_ROWS, whole(a.limit, 200)) };
        let at = String(a.at || "");
        if (at !== "tables" && !(at.startsWith("tables/") && tables.includes(at.slice(7))) && !(data && (Object.hasOwn(TOP, at) || (at.startsWith("sites/") && views.get("site list").some((s) => s.name === at.slice(6)))))) at = "";
        const crumbs = [{ at: "", name: title }];
        if (!at) return data ? { title, at, crumbs, branches: branches(), ...open("pages")(ask), notes } : { title, at, crumbs, branches: inTables(), notes: notes.concat(kept) };
        if (TOP[at]) return { title, at, crumbs: [...crumbs, { at, name: TOP[at][0] }], ...open(at)(ask), notes: at === "searches" && ask.q === "" ? ["A page of results that was opened again within five minutes, or loaded again, counts as the same search."] : [] };
        // The pages of one site: the same rows as all of them, with the site already chosen.
        if (at.startsWith("sites/")) { const name = at.slice(6), v = open("pages")({ ...ask, filters: { ...filters, site: [name] } }); return { title, at, crumbs: [...crumbs, { at: "sites", name: "Sites" }, { at, name }], ...v, filters: v.filters.filter((f) => f.id !== "site"), notes: [] }; }
        if (data) crumbs.push({ at: "tables", name: "Tables" });
        if (at === "tables") return { title, at, crumbs, branches: inTables(), notes: ["Each table as the browser keeps it. A number of 17 digits is a time in microseconds: click a row to see it as a date."].concat(kept) };
        const key = at.slice(7), lost = placed(key).lost;
        return { title, at, crumbs: [...crumbs, { at, name: db.tables.get(key).name }], ...open(at)(ask), notes: lost ? [`${many(lost, "part", "parts")} of this table could not be read.`] : [] };
      } };
    }

    // Every row of one table, whole, for checking this against SQLite itself.
    function tables(bytes) {
      const db = database(bytes);
      return db && { names: [...db.tables.keys()], columns: (name) => columnsOf(db.tables.get(name).sql).list, rows: (name, columns) => { const out = []; db.rows(name, columns, (r) => out.push(r)); return out; }, state: db };
    }
    return { read, look, tables };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).browser = reader;
})(typeof window !== "undefined" ? window : globalThis);
