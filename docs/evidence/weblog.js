// Reads web server logs and points at the requests worth reading: IIS (W3C, its older native layout, NCSA and
// HTTPERR), Apache, nginx and Tomcat (common, combined, with the site's name in front, and error logs), and
// Exchange's HttpProxy, ECP and OWA logs. docs/evidence/README.md has the contract.
//
//   TRAWL_READERS.weblog().read(bytes, where)    the whole result
//   TRAWL_READERS.weblog().open(where)           { push(bytes), end() } for a log too large to hold whole
//   TRAWL_READERS.weblog().look(bytes, where)    { view(ask) }: one log as a table to search, filter and sort
//
// A busy log has millions of requests, so a request is counted and never an event of its own. An event is one address
// and one sign: `t` is the last time, `first` the first, `count` how many requests, `host` the address, `page` the page
// as the log has it (`path` stays empty: it is not a file on the disk), `sign` which sign and `level` how much it
// matters: "low", "medium" or "high". For `web-new-page`, `t` and `first` are both when the page first answered.
//   web-shell      a script page that looks like a way in left on the server (web shell)
//   web-attack     requests that are known attacks. An address whose every try was refused has one low event for them all
//   web-scan       an address that asked for very many pages that are not there, or named itself as a scanner
//   web-login      passwords guessed on a sign-in page
//   web-big        far more sent to one address than to others, or an archive only one address fetched
//   web-new-page   a script page that first answered part way through the log, for almost nobody
// Values that carry a password, key, token or session are never returned, from a request or a damaged line.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { head: 65536, block: 1 << 20, line: 20000, carry: 1 << 18, ips: 400000, pages: 200000, agents: 20000, uses: 8, usesOdd: 50, big: 20000, rows: 200, cell: 300, sortText: 200000,
      shells: 300, attacks: 1000, refused: 200, scans: 200, logins: 200, large: 20, fresh: 20 };
    const HIDDEN = "(hidden)";
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const plural = (n, one, many) => count(n) + " " + (n === 1 ? one : many || one + "s");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim(), most || MOST.cell);
    const stamp = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");
    function size(n) {
      if (n < 1000) return plural(n, "byte");
      let u = -1;
      do { n /= 1000; u++; } while (n >= 999.5 && u < 3);
      return (n < 10 ? n.toFixed(1).replace(/\.0$/, "") : String(Math.round(n))) + " " + ["kB", "MB", "GB", "TB"][u];
    }
    // A piece of a longer text keeps the whole of it in memory. This makes a copy that stands alone.
    const own = (s) => (s.length < 13 ? s : ("~" + s).slice(1));

    // ---- what is safe to show
    const SECRET = /pass|pwd|token|secret|sess(?:ion|id|$)|auth(?!or(?!iz))|key(?!word|board)|code|credential|cookie|sig(?:nature)?$|jwt|otp$|^pin$|sid$|saml|ticket|assertion|nonce|viewstate$|eventvalidation|csrf|xsrf|hash|rps-cat|sap-contextid|^state$/i;
    const NO_SECRET = /^(?:(?:zip|post|postal|country|currency|lang|language|area|error|status|product|item|colou?r|http)[_-]?code|unicode|codepage|author|session_?type|token_?type|authtype|authenticationtype|keywords?|errorcode|haspassword|isauthenticated|authenticateduser)$/i;
    const secret = (name) => SECRET.test(name) && !NO_SECRET.test(name);
    // %41 and + turned back into letters. Done byte by byte, because an attack is often not valid text.
    const once = (s) => s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    function plain(s, query) {
      if (query && s.indexOf("+") >= 0) s = s.replace(/\+/g, " ");
      for (let i = 0; i < 3 && s.indexOf("%") >= 0; i++) { const next = once(s); if (next === s) break; s = next; }
      return s;
    }
    // Free text: a message, a damaged line, a value. Takes out what follows a name that says it is a secret, and
    // whatever looks like a sign-in or a signed token wherever it is.
    function maskText(s) {
      return s
        .replace(/\b((?:set-)?cookie2?|(?:proxy-)?authorization|x-[\w-]{0,30}(?:key|token))(\s*:\s*)[^\r\n]*/gi, (_, name, mid) => name + mid + HIDDEN)
        .replace(/([\w.$\[\]-]{1,80})("?\s{0,3}(?:=|:|%3d|%253d)\s{0,3})("[^"]*"?|'[^']*'?|[^\s&;,"'<>|]+)/gi, (all, name, mid, value) => (secret(name) && !/^\/\//.test(value) ? name + mid + HIDDEN : all))
        .replace(/\b(basic|bearer|negotiate|ntlm|digest)([ +]|%20)+[\w+/=.~%-]{6,}/gi, "$1 " + HIDDEN)
        .replace(/\beyJ[\w-]{8,}(?:\.[\w-]*){0,4}/g, HIDDEN)
        .replace(/:\/\/[^\s/@?#]{1,200}@/g, "://" + HIDDEN + "@")
        .replace(/\((?:[ASFX]\([^()]{8,80}\)){1,4}\)/g, HIDDEN)
        .replace(/\bServer~[^\s,;"&]*/g, HIDDEN) // the cookie Exchange gives for its server behind
        .replace(/\b(net1?(?:\.exe)?[ +]+user[ +]+[^\s+]+[ +]+)(?!\/)[^\s+]+/gi, "$1" + HIDDEN)
        .replace(/([ +][-/](?:p|pw|pass|password|pwd|asplaintext)[ +:=]+)(?!-)[^\s+&]+/gi, "$1" + HIDDEN);
    }
    // A value can hold a whole address of its own, with its own secrets, written as %3Ftoken%3D.
    function maskValue(v) {
      const open = plain(v, true), safe = maskText(open);
      return safe === open ? maskText(v) : safe;
    }
    function maskQuery(q) {
      return q.split("&").map((part) => {
        const eq = part.indexOf("="), name = eq < 0 ? "" : plain(part.slice(0, eq), true);
        if (eq < 0) return maskValue(part);
        // "?redirect/token=…" and "a?token=…" carry a name inside a name.
        return part.slice(0, eq + 1) + (secret(name.split(/[?/;]/).pop().trim()) && part.length > eq + 1 ? HIDDEN : maskValue(part.slice(eq + 1)));
      }).join("&");
    }
    const maskPath = (p) => maskValue(p).replace(/(\/[\w-]{0,40}(?:reset|verify|confirm|activat|invit|token|unsubscribe|magic)[\w-]{0,40}\/)(?=[^/]*\d)[\w=.~-]{12,}/gi, "$1" + HIDDEN);
    const maskUrl = (page, query) => maskPath(page) + (query ? "?" + maskQuery(query) : "");
    // An address with everything in it, such as the page a request came from.
    function maskAddress(s) {
      const q = s.indexOf("?");
      return q < 0 ? maskPath(s) : maskUrl(s.slice(0, q), s.slice(q + 1));
    }

    // ---- times
    const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
    const two = (s, i) => (s.charCodeAt(i) - 48) * 10 + s.charCodeAt(i + 1) - 48;
    // Seconds since midnight from HH:MM:SS, or -1.
    function clock(s, i) {
      const h = two(s, i), m = two(s, i + 3), c = two(s, i + 6);
      return h >= 0 && h < 24 && m >= 0 && m < 60 && c >= 0 && c < 61 && s.charCodeAt(i + 2) === 58 && s.charCodeAt(i + 5) === 58 ? h * 3600 + m * 60 + c : -1;
    }
    function midnight(y, mo, d) {
      const t = Date.UTC(y, mo, d) / 1000, back = new Date(t * 1000);
      return y >= 1990 && y < 2100 && back.getUTCMonth() === mo && back.getUTCDate() === d ? t : 0;
    }
    // The start of a day as written. A log has the same day on thousands of lines, so the last one is kept.
    function days(pattern, order) {
      let last = "", t = 0;
      return (s) => {
        if (s === last) return t;
        const m = pattern.exec(s), y = m ? +m[order[0]] : 0;
        last = own(s);
        t = m ? midnight(y < 100 ? 2000 + y : y, isNaN(+m[order[1]]) ? MONTHS[m[order[1]].toLowerCase()] : m[order[1]] - 1, +m[order[2]]) : 0;
        return t;
      };
    }

    // ---- addresses
    const INSIDE = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.0\.0\.0$|::1$|fe80:|f[cd][0-9a-f]{2}:|::ffff:(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.))/i;
    const ADDRESS = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:.]{1,40}(?:%\w{1,20})?)$/i;
    // Without a port or brackets: "[2001:db8::7]:443", "192.0.2.1:50000".
    const bare = (s) => s.replace(/^\[([^\]]*)\](?::\d+)?$/, "$1").replace(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/, "$1");
    // Behind a proxy the visitor is in a header. The nearest proxy writes at the end, so the last outside address is the one to trust.
    function forwarded(s) {
      if (!s || s === "-") return "";
      const all = s.replace(/["+]/g, " ").split(/[,\s]+/).map(bare).filter((a) => ADDRESS.test(a));
      for (let i = all.length - 1; i >= 0; i--) if (!INSIDE.test(all[i])) return all[i];
      return all[0] || "";
    }

    // ---- the layouts. Each has parse(line, r), which fills in r and says whether the line could be read, and
    // more(line, r), everything on the line as [name, value].
    const record = () => ({ t: 0, host: "", method: "", page: "", query: "", status: 0, sent: 0, took: 0, ua: "", ref: "", user: "", via: "", said: "", level: "", gone: false, forged: false });
    const dash = (s) => (s === "-" || s === undefined ? "" : s);

    const W3C = { host: ["c-ip"], method: ["cs-method"], page: ["cs-uri-stem"], whole: ["cs-uri"], query: ["cs-uri-query"], status: ["sc-status"], sent: ["sc-bytes"], took: ["time-taken"], ua: ["cs(user-agent)"], ref: ["cs(referer)"],
      user: ["cs-username"], reason: ["s-reason"], via: ["x-forwarded-for", "cs(x-forwarded-for)", "true-client-ip", "cs(true-client-ip)", "cf-connecting-ip", "x-real-ip", "x-client-ip"] };
    const isWeb = (names) => names.some((n) => n === "cs-uri-stem" || n === "cs-uri") && names.includes("c-ip") && !names.some((n) => n === "x-fullpath" || n === "x-session");
    function w3c(fields, date) {
      const names = fields.map((n) => n.toLowerCase()), at = {}, f = new Array(names.length), day = days(/^(\d{4})-(\d\d)-(\d\d)$/, [1, 2, 3]);
      for (const k of Object.keys(W3C)) at[k] = W3C[k].reduce((found, n) => (found >= 0 ? found : names.indexOf(n)), -1);
      const dateAt = names.indexOf("date"), timeAt = names.indexOf("time"), fixed = date ? day(date) : 0;
      const layout = { sort: at.reason >= 0 ? "httperr" : "w3c", names: names.join(" "), sent: at.sent >= 0, took: at.took >= 0, ua: at.ua >= 0, ref: at.ref >= 0, user: at.user >= 0, via: at.via >= 0, sep: " ",
        cut(line) {
          let i = 0, a = 0;
          for (; i < f.length; i++) {
            const b = line.indexOf(layout.sep, a);
            if (b < 0) { f[i++] = line.slice(a); a = line.length; break; }
            f[i] = line.slice(a, b);
            a = b + 1;
          }
          return i === f.length && (a >= line.length || !line.slice(a).trim());
        },
        parse(line, r) {
          if (!layout.cut(line)) return false;
          const start = dateAt >= 0 ? day(f[dateAt]) : fixed, s = timeAt >= 0 ? clock(f[timeAt], 0) : 0;
          if ((dateAt >= 0 && !start) || s < 0) return false;
          r.t = start ? start + s : 0;
          r.host = dash(f[at.host]);
          r.method = at.method >= 0 ? dash(f[at.method]) : "";
          if (at.page >= 0) { r.page = f[at.page]; r.query = at.query >= 0 ? dash(f[at.query]) : ""; }
          else { const u = dash(f[at.whole]), q = u.indexOf("?"); r.page = q < 0 ? u : u.slice(0, q); r.query = q < 0 ? "" : u.slice(q + 1); }
          const status = at.status >= 0 ? f[at.status] : "-";
          r.status = status === "-" ? 0 : +status;
          if (!(r.status >= 0 && r.status < 1000)) return false;
          r.sent = at.sent >= 0 ? +f[at.sent] || 0 : 0;
          r.took = at.took >= 0 ? +f[at.took] || 0 : 0;
          r.ua = at.ua >= 0 ? dash(f[at.ua]) : "";
          r.ref = at.ref >= 0 ? dash(f[at.ref]) : "";
          r.user = at.user >= 0 ? dash(f[at.user]) : "";
          r.level = at.reason >= 0 ? dash(f[at.reason]) : "";
          r.via = "";
          if (at.via >= 0 && f[at.via] !== "-") { const a = forwarded(f[at.via]); if (a && INSIDE.test(r.host)) { r.via = r.host; r.host = a; } }
          return r.host.length < 60;
        },
        more(line) { return layout.cut(line) ? fields.map((n, i) => [n, f[i]]) : []; } };
      return layout;
    }

    // Apache, nginx, Tomcat and IIS's NCSA: address, two names, [time zone], "request", answer, bytes, "came from", "program".
    const NCSA = /^(?:\S+ )?(\S+) \S+ .{0,300}?\[\d\d\/[a-z]{3}\/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] /i;
    function ncsa() {
      const day = days(/^(\d\d)\/([a-z]{3})\/(\d{4})$/i, [3, 2, 1]);
      let site = "", protocol = "", rest = "", ident = "";
      const layout = { sort: "ncsa", names: "ncsa", sent: true, took: false, ua: false, ref: false, user: true, via: false,
        parse(line, r) {
          let b = line.indexOf(" [");
          for (let i = 0; i < 4 && b >= 0 && !(line.charCodeAt(b + 28) === 93 && line.charCodeAt(b + 4) === 47); i++) b = line.indexOf(" [", b + 2);
          if (b < 0 || line.charCodeAt(b + 28) !== 93) return false;
          const start = day(line.slice(b + 2, b + 13)), s = clock(line, b + 14), sign = line.charCodeAt(b + 23), zone = two(line, b + 24) * 3600 + two(line, b + 26) * 60;
          if (!start || s < 0 || (sign !== 43 && sign !== 45) || !(zone >= 0 && zone < 54000)) return false;
          r.t = start + s + (sign === 43 ? -zone : zone);
          // Who asked. With the site's name in front, the address is the second word.
          let a = line.indexOf(" ");
          r.host = line.slice(0, a);
          site = "";
          if (a < b && line.charCodeAt(a + 1) !== 45) {
            const c = line.indexOf(" ", a + 1), second = line.slice(a + 1, c);
            if (c <= b && ADDRESS.test(second) && !ADDRESS.test(r.host)) { site = r.host; r.host = second; a = c; }
          }
          const c = line.indexOf(" ", a + 1);
          ident = c > 0 && c <= b ? line.slice(a + 1, c) : "";
          r.user = c > 0 && c < b ? dash(line.slice(c + 1, b)) : "";
          if (r.user === '""') r.user = "";
          // The request, up to the quote that an answer follows.
          const q = line.indexOf('"', b + 29);
          if (q < 0) return false;
          let e = line.indexOf('"', q + 1);
          for (let d = 0; e >= 0; e = line.indexOf('"', e + 1)) { d = line.charCodeAt(e + 2); if (line.charCodeAt(e + 1) === 32 && ((d >= 48 && d <= 57) || d === 45)) break; }
          if (e < 0) return false;
          let p = line.indexOf(" ", e + 2);
          if (p < 0) return false;
          const status = line.slice(e + 2, p);
          r.status = status === "-" ? 0 : +status;
          if (!(r.status >= 0 && r.status < 1000)) return false;
          let z = line.indexOf(" ", p + 1);
          if (z < 0) z = line.length;
          const bytes = line.slice(p + 1, z);
          r.sent = bytes === "-" ? 0 : +bytes;
          if (!(r.sent >= 0) || !bytes) return false;
          const x = line.indexOf(" ", q + 1), y = line.lastIndexOf(" ", e - 1), c0 = line.charCodeAt(q + 1);
          protocol = "";
          if (x < 0 || x >= e || x - q > 21 || c0 < 65 || c0 > 90) { r.method = ""; r.page = dash(line.slice(q + 1, e)); r.query = ""; }
          else {
            r.method = line.slice(q + 1, x);
            const end = y > x && line.startsWith("HTTP/", y + 1) ? y : e, ask = line.indexOf("?", x + 1);
            if (end === y) protocol = line.slice(y + 1, e);
            r.page = line.slice(x + 1, ask > 0 && ask < end ? ask : end);
            r.query = ask > 0 && ask < end ? line.slice(ask + 1, end) : "";
          }
          r.ref = r.ua = r.via = rest = "";
          if (line.charCodeAt(z + 1) !== 34) { rest = line.slice(z + 1); return true; }
          // The two quoted parts of the combined layout. An unfinished one means the line was cut off.
          const close = (i) => { let k = line.indexOf('"', i); while (k > 0 && line.charCodeAt(k - 1) === 92) k = line.indexOf('"', k + 1); return k; };
          const r1 = close(z + 2);
          if (r1 < 0) return false;
          r.ref = dash(line.slice(z + 2, r1));
          layout.ref = true;
          if (line.charCodeAt(r1 + 2) !== 34) { rest = line.slice(r1 + 2); return true; }
          const u1 = close(r1 + 3);
          if (u1 < 0) return false;
          r.ua = dash(line.slice(r1 + 3, u1));
          layout.ua = true;
          if (u1 + 2 < line.length) {
            rest = line.slice(u1 + 2);
            if (INSIDE.test(r.host)) { const m = /"([^"]{3,300})"/.exec(rest), was = m ? forwarded(m[1]) : ""; if (was) { r.via = r.host; r.host = was; layout.via = true; } }
          }
          return true;
        },
        more(line, r) { return [["cs-host", site], ["ident", dash(ident)], ["cs-username", r.user], ["cs-version", protocol], ["cs(Referer)", r.ref], ["also on the line", rest]]; } };
      return layout;
    }

    // IIS's older native layout, with commas: address, name, date, time, service, server, its address, time taken,
    // bytes in, bytes out, answer, Windows' own error, kind of request, page, what follows the ?.
    const NATIVE = /^\s*[0-9a-f.:]{3,45}, [^,]{0,120}, \d{1,2}\/\d{1,2}\/\d{2,4}, \d{1,2}:\d\d:\d\d, [^,]{1,40}, /i;
    function native() {
      const us = days(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/, [3, 1, 2]), other = days(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/, [3, 2, 1]);
      let f = [];
      const layout = { sort: "native", names: "native", sent: true, took: true, ref: false, user: true, via: false, local: true,
        parse(line, r) {
          f = line.split(", ");
          if (f.length < 14 || f.length > 200) return false;
          const start = us(f[2].trim()) || other(f[2].trim()), s = clock(f[3].trim().padStart(8, "0"), 0);
          if (!start || s < 0) return false;
          r.t = start + s;
          r.host = f[0].trim(); r.user = dash(f[1].trim()); r.took = +f[7] || 0; r.sent = +f[9] || 0; r.status = +f[10]; r.method = f[12].trim();
          if (!(r.status >= 0 && r.status < 1000)) return false;
          const last = f.length > 14 ? f.pop().replace(/,\s*$/, "").trim() : "-";
          r.page = f.slice(13).join(", ").replace(/,\s*$/, "").trim(); r.query = dash(last);
          r.ua = r.ref = r.via = "";
          return true;
        },
        more(line, r) { return layout.parse(line, r) ? [["cs-username", r.user], ["s-sitename", f[4]], ["s-computername", f[5]], ["s-ip", f[6]], ["cs-bytes", f[8]], ["sc-win32-status", f[11]]] : []; } };
      return layout;
    }

    // Error logs. A line is a time, how bad it is and a message, with the address when a request was the cause.
    const APACHE_ERROR = /^\[(?:mon|tue|wed|thu|fri|sat|sun) ([a-z]{3}) {1,2}(\d{1,2}) (\d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\] \[(?:([\w-]*):)?(\w+)\] /i;
    const NGINX_ERROR = /^(\d{4})\/(\d\d)\/(\d\d) (\d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: /;
    const NOT_THERE = /File does not exist|No such file or directory|script not found|not found or unable to stat|AH01630|AH01797|client denied by server|access forbidden by rule|Primary script unknown/i;
    function errors(nginx) {
      const pattern = nginx ? NGINX_ERROR : APACHE_ERROR;
      const layout = { sort: "errors", names: nginx ? "nginx" : "apache", sent: false, took: false, ref: false, user: false, via: false, local: true, says: true,
        parse(line, r) {
          const m = pattern.exec(line);
          if (!m) return false;
          const start = nginx ? midnight(+m[1], m[2] - 1, +m[3]) : midnight(+m[4], MONTHS[m[1].toLowerCase()], +m[2]), s = clock(nginx ? m[4] : m[3], 0);
          if (!start || s < 0) return false;
          let said = line.slice(m[0].length);
          r.t = start + s; r.level = (nginx ? m[5] : m[6]).toLowerCase();
          r.host = r.method = r.page = r.query = r.ua = r.ref = r.user = r.via = "";
          r.status = r.sent = r.took = 0;
          const from = nginx ? /, client: ([0-9a-f.:]{2,45})/i.exec(said) : /\[(?:remote|client) ([^\]\s]{2,60})\] ?/i.exec(said);
          if (from) r.host = bare(nginx ? from[1] : from[1].replace(/^((?:[0-9a-f]{0,4}:){2,}[0-9a-f:]*):\d{4,5}$/i, "$1"));
          if (!nginx) said = said.replace(/^(?:\[(?:pid|client|remote) [^\]]{0,100}\] ?){1,3}/i, "");
          const asked = nginx ? /, request: "([A-Z]{1,20}) (\S+)/.exec(said) : null;
          const url = asked ? asked[2] : (/(?:Invalid URI in request|invalid URI path) \(?(?:[A-Z]{1,20} )?(\S+?)(?:\)|\s|$)/i.exec(said) || [])[1] || "";
          if (asked) r.method = asked[1];
          const q = url.indexOf("?");
          r.page = q < 0 ? url : url.slice(0, q); r.query = q < 0 ? "" : url.slice(q + 1);
          r.said = said;
          r.gone = NOT_THERE.test(said);
          return true;
        },
        more(line, r) { return [["cs-method", r.method], ["cs-uri", r.page ? maskUrl(r.page, r.query) : ""]]; } };
      return layout;
    }

    // Exchange: values between commas, in quotes when they hold one.
    function commas(line) {
      const out = [];
      for (let i = 0; i <= line.length && out.length < 400;) {
        if (line.charCodeAt(i) !== 34) { let e = line.indexOf(",", i); if (e < 0) e = line.length; out.push(line.slice(i, e)); i = e + 1; continue; }
        let e = i + 1, part = "";
        for (;;) { const k = line.indexOf('"', e); if (k < 0) return null; part += line.slice(e, k); if (line.charCodeAt(k + 1) !== 34) { e = k + 1; break; } part += '"'; e = k + 2; }
        out.push(part);
        i = e + 1;
      }
      return out;
    }
    const EXCHANGE = { time: ["datetime", "timestamp", "date-time"], host: ["clientipaddress", "clientip", "client-ip"], method: ["method"], page: ["urlstem"], query: ["urlquery"], status: ["httpstatus"], sent: ["responsebytes"],
      ua: ["useragent"], user: ["authenticateduser"], anchor: ["anchormailbox"], backend: ["backendcookie"] };
    function exchange(fields, sort) {
      const names = fields.map((n) => n.trim().toLowerCase()), at = {}, day = days(/^(\d{4})-(\d\d)-(\d\d)$/, [1, 2, 3]);
      for (const k of Object.keys(EXCHANGE)) at[k] = EXCHANGE[k].reduce((found, n) => (found >= 0 ? found : names.indexOf(n)), -1);
      const web = at.page >= 0;
      let f = null;
      const get = (k) => (at[k] >= 0 ? dash(f[at[k]] || "") : "");
      const layout = { sort: "exchange", kind: sort, names: names.join(","), sent: at.sent >= 0, took: false, ua: at.ua >= 0, ref: false, user: at.user >= 0, via: false, says: !web,
        header: (line) => line.slice(0, names[0].length + 1).toLowerCase() === names[0] + ",",
        parse(line, r) {
          f = commas(line);
          if (!f || (web && f.length < names.length) || f.length < 2) return false;
          const when = at.time >= 0 ? f[at.time] : f[0], start = day(when.slice(0, 10)), s = clock(when, 11);
          if (!start || s < 0) return false;
          r.t = start + s;
          r.host = bare(get("host")); r.method = get("method").toUpperCase(); r.page = get("page"); r.query = get("query").replace(/^\?/, "");
          r.status = +get("status") || 0; r.sent = +get("sent") || 0; r.took = 0; r.ua = get("ua"); r.user = get("user"); r.ref = r.via = r.level = "";
          r.said = web ? "" : f.slice(1).join(", ");
          // ProxyLogon: a cookie that names a server and a page behind it, from somebody who is not signed in.
          r.forged = web ? !r.user && (/^ServerInfo~[^*]*\//i.test(get("anchor")) || /^Server~[^*]*\/.*~/i.test(get("backend"))) : /Set-\w+VirtualDirectory/i.test(line) && /<[s]cript|script\s+language|runat/i.test(line);
          return true;
        },
        more(line) { f = commas(line); return f ? fields.map((n, i) => [n.trim(), f[i]]) : []; } };
      return layout;
    }

    // ---- which layout a log has, from its first lines
    // The order IIS writes its fields in never changes, so a log whose top is missing can still be read by how many there are.
    const IIS_ALL = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken";
    const IIS_ORDERS = [IIS_ALL.replace(" sc-bytes cs-bytes", ""), IIS_ALL, IIS_ALL.replace(" cs(Referer)", "").replace(" sc-bytes cs-bytes", "")];
    const share = (lines, pattern) => lines.reduce((n, l) => n + (pattern.test(l) ? 1 : 0), 0) / lines.length;
    const NOT_WEB = /^(?:USER|PASS|RETR|STOR|CWD|HELO|EHLO|MAIL|RCPT|DATA|QUIT|ControlChannelOpened|DataChannelOpened)$/i;
    const OTHER_LOG = /\\(?:FTPSVC|SMTPSVC|MSFTPSVC|NNTPSVC)\d*(?:\\|$)/i;
    function recognise(text, where) {
      const lines = text.split("\n").map((l) => l.replace(/\r$/, ""));
      if (lines.length > 1) lines.pop(); // it can be cut off
      const full = lines.filter((l) => l.trim()).slice(0, 200), marks = full.filter((l) => l[0] === "#"), rows = full.filter((l) => l[0] !== "#").slice(0, 60);
      const named = /^(?:access|error|other_vhosts|ssl_access|localhost_access|httpd?|nginx|u_ex|ex\d|nc\d|in\d)/i.test(where.name);
      const head = marks.find((l) => /^#Fields:/i.test(l)), sort = (/^#Log-type:\s*(.*)$/i.exec(marks.find((l) => /^#Log-type:/i.test(l)) || "") || [])[1] || "";
      if (head) {
        const names = head.slice(8).trim();
        if (/^[^,\s]+,/.test(names)) return /urlstem/i.test(names) || /^(?:HttpProxy|ECP|OWA)\b/i.test(sort) ? exchange(names.split(","), sort) : null;
        const fields = names.split(/\s+/);
        if (!isWeb(fields.map((n) => n.toLowerCase())) || OTHER_LOG.test("\\" + where.folder)) return null;
        const layout = w3c(fields, dateOf(marks)), method = fields.findIndex((n) => /^cs-method$/i.test(n));
        if (method >= 0 && rows.some((l) => NOT_WEB.test(l.split(" ")[method] || ""))) return null;
        // Fields can come after some requests, in a log whose top is missing.
        if (full[0][0] !== "#") { const early = guess(rows); if (early) return early; }
        return layout;
      }
      if (!rows.length) return null;
      if (/^DateTime,/i.test(rows[0]) && /,UrlStem,/i.test(rows[0])) return exchange(rows[0].split(","), "HttpProxy Logs");
      const enough = named ? 0.1 : 0.5;
      if (share(rows, NCSA) >= enough) return ncsa();
      if (share(rows, NATIVE) >= enough) return native();
      if (share(rows, APACHE_ERROR) >= enough / 2) return errors(false);
      if (share(rows, NGINX_ERROR) >= enough / 2) return errors(true);
      return guess(rows);
    }
    const dateOf = (marks) => (/^#Date:\s*(\d{4}-\d\d-\d\d)/i.exec(marks.filter((l) => /^#Date:/i.test(l)).pop() || "") || [])[1] || "";
    function guess(rows) {
      const some = rows.filter((l) => /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [0-9a-f.:]{3,45} [A-Z]{3,20} \//i.test(l));
      if (!some.length || some.length < rows.length * 0.5) return null;
      for (const order of IIS_ORDERS) {
        const layout = w3c(order.split(" "), ""), r = record();
        if (some.filter((l) => layout.parse(l, r) && ADDRESS.test(r.host) && r.status >= 100).length >= some.length * 0.8) { layout.guessed = true; return layout; }
      }
      return null;
    }
    function nameOf(layout, where) {
      const at = (where.folder + "\\" + where.name).toLowerCase();
      const server = /nginx/.test(at) ? "nginx" : /tomcat|catalina|localhost_access/.test(at) ? "Tomcat" : /apache|httpd|xampp|wamp/.test(at) ? "Apache" : "";
      if (layout.sort === "w3c") return "IIS web server log";
      if (layout.sort === "httperr") return "Log of requests Windows turned away before the web site saw them (HTTPERR)";
      if (layout.sort === "native") return "IIS web server log, in its older layout";
      if (layout.sort === "exchange") return "Exchange web log (" + tidy(layout.kind || "HttpProxy", 40).replace(/\s*Logs?$/i, "") + ")";
      if (layout.sort === "errors") return (layout.names === "nginx" ? "nginx" : "Apache") + " error log";
      return /w3svc|inetpub/.test(at) ? "IIS web server log, in the NCSA layout" : server ? server + " access log" : "Web server access log";
    }

    // ---- lines, from pieces of any size. Whole lines are turned into text a block at a time.
    // on(text, bytes, at): some whole lines, the same as bytes, and where they start in the file.
    function feeder(on) {
      const utf8 = new TextDecoder("utf-8", { ignoreBOM: true }), carry = new Uint8Array(MOST.carry + 1);
      let have = 0, carryAt = 0, at = 0, skipping = false;
      const emit = (b, from) => on(utf8.decode(b), b, from);
      function hold(b, from) {
        if (!have) carryAt = from;
        const n = Math.min(b.length, MOST.carry - have);
        carry.set(b.subarray(0, n), have);
        have += n;
        if (n < b.length) { carry[have++] = 10; emit(carry.subarray(0, have), carryAt); have = 0; skipping = true; } // far too long to be a line
      }
      function piece(b) {
        const base = at;
        let from = 0;
        at += b.length;
        if (skipping) { const e = b.indexOf(10); if (e < 0) return; from = e + 1; skipping = false; }
        if (have) {
          const e = b.indexOf(10, from);
          if (e < 0) { hold(b.subarray(from), base + from); return; }
          hold(b.subarray(from, e + 1), base + from);
          if (have) emit(carry.subarray(0, have), carryAt);
          have = 0; skipping = false; from = e + 1;
        }
        const last = b.lastIndexOf(10);
        if (last >= from) { emit(b.subarray(from, last + 1), base + from); from = last + 1; }
        if (from < b.length) hold(b.subarray(from), base + from);
      }
      return {
        push(b) { for (let i = 0; i < b.length; i += MOST.block) piece(b.subarray(i, i + MOST.block)); },
        end() { if (have) emit(carry.subarray(0, have), carryAt); have = 0; },
      };
    }
    // A log saved again by PowerShell is UTF-16. It is turned into UTF-8 as it comes.
    function widths(b) {
      const bom = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "";
      if (bom) return bom;
      const n = Math.min(b.length, 512) & ~1;
      let odd = 0, even = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      return n >= 16 && odd > n * 0.4 && !even ? "utf-16le" : n >= 16 && even > n * 0.4 && !odd ? "utf-16be" : "";
    }
    function isText(b) {
      const n = Math.min(b.length, 8192);
      let bad = 0;
      for (let i = 0; i < n; i++) if (b[i] < 9 || (b[i] > 13 && b[i] < 32)) bad++;
      return n > 0 && bad < n * 0.05;
    }

    // ---- known attacks. `path` is tried on a page's address and `query` on what follows the ?, both turned into plain
    // letters first; `raw` on the page as it was written. `sure`: an ordinary visitor has no reason to send it.
    const EXT = "(?:aspx?|ashx|asmx|asa|cer|cshtml|php\\d?|phtml|phar|jspx?|jspf|cfm|cfc)";
    const RUN = "(?:whoami\\b|ipconfig\\b|ifconfig\\b|systeminfo\\b|tasklist\\b|nltest\\b|quser\\b|query\\s+user|net1?(?:\\.exe)?\\s+(?:user|group|localgroup|view|share|use)\\b|netstat\\s+-|wmic\\s+\\w|cmd(?:\\.exe)?\\s+\\/c|powershell(?:\\.exe)?\\s+-|certutil(?:\\.exe)?\\s+-|bitsadmin\\s+\\/|rundll32\\s|vssadmin\\s|ntdsutil\\b|procdump|uname\\s+-|cat\\s+\\/|(?:wget|curl)\\s+(?:-\\S+\\s+){0,5}https?:|nc\\s+-|bash\\s+-[ci]|\\/bin\\/(?:ba)?sh|reg(?:\\.exe)?\\s+(?:add|query|save)\\s+hk|chmod\\s+[0-7+]|rm\\s+-rf|(?:type|dir)\\s+c:\\\\)";
    const SIGNS = [null,
      { id: "log4shell", sure: true, words: "Log4Shell (CVE-2021-44228)", why: "a string that makes a Java program with an old Log4j fetch and run code", path: /\$\{[^}]{0,80}(?:jndi|\$\{|lower:|upper:|::-|env:)/i, query: /\$\{[^}]{0,80}(?:jndi|\$\{|lower:|upper:|::-|env:)/i },
      { id: "shellshock", sure: true, words: "Shellshock (CVE-2014-6271)", why: "a command for the server hidden in the name of the visitor's program" },
      { id: "proxyshell", sure: true, words: "ProxyShell on Exchange", why: "Exchange is asked for its own inner pages by way of autodiscover.json", path: /^\/owa\/[^/]*@[^/]*\/powershell/i, query: /x-rps-cat=|email=autodiscover\/autodiscover\.json/i },
      { id: "proxylogon", sure: true, words: "ProxyLogon on Exchange (CVE-2021-26855)", why: "a request made to look like one of the Exchange server's own" },
      { id: "toolshell", sure: true, words: "ToolShell on SharePoint (CVE-2025-53770)", why: "ToolPane.aspx, or a page ToolShell leaves behind, asked for without a sign-in", path: /\/spinstall\d{0,2}\.aspx|\/debug_dev\.js$/i },
      { id: "viewstate", sure: true, words: "code hidden in a page's saved state (ViewState)", why: "ASP.NET unpacks the state of a page from the request, and this one holds code", query: /__viewstate=\/wEy/i },
      { id: "viewstate-tool", words: "sent the way a ViewState attack tool sends", why: "the visitor's program says Mozilla/5.0 twice, as one known attack tool does and a browser does not" },
      { id: "php-cgi", sure: true, words: "PHP settings changed from the address (CVE-2024-4577)", why: "PHP on Windows is told to run what the request carries", query: /^\s*(?:\xad|-)\s*[ds]\b.{0,300}(?:allow_url_include|auto_prepend_file|cgi\.force_redirect)|^\xad[a-z]\b|allow_url_include.{0,60}auto_prepend_file/i, path: /\/php-cgi(?:\.exe)?$/i },
      { id: "upload", sure: true, words: "a script page put straight on the server", why: "the request asks the web server to save a script page (PUT or MOVE)" },
      { id: "struts", sure: true, words: "Struts and other Java holes", why: "code for a Java program in the address", path: /%?\$?\{\s*\(?#|\$\{\s*\(|@java\.lang/i, query: /%\{\s*\(?#|\$\{\s*[#(]|@java\.lang|redirect:\s*\$\{|class\.module\.classloader|java\.lang\.runtime/i },
      { id: "php-app", sure: true, words: "a known hole in a PHP program", why: "PHPUnit, ThinkPHP, Laravel, Drupal, Joomla or vBulletin asked to run code or give up its settings", path: /\/eval-stdin\.php$|\/_ignition\/execute-solution|\/widget_tabbedcontainer_tab_panel|\/api\/index\.php\/v1\/config\/application/i, query: /invokefunction|think\\app|call_user_func_array|element_parents=.{0,60}#value/i },
      { id: "edge", sure: true, words: "a known hole in a gateway or a server program", why: "an address used against Citrix, F5, Fortinet, Pulse, MOVEit, ScreenConnect, Confluence, WebLogic, SAP or Jenkins",
        path: /\/vpns\/|\/gwtest\/formssso|\/tmui\/login\.jsp\/|\/remote\/fgt_lang|\/dana-na\/\.\.|\/dana\/html5acc\/|\/human2\.aspx|\/setupwizard\.aspx\/.|\/setup\/setupadministrator\.action|\/wls-wsat\/|\/_async\/asyncresponseservice|\/images\/.{0,20}console\.portal|\/developmentserver\/metadatauploader|\/descriptorbyname\/.{1,80}checkscript/i, query: /bootstrapstatusprovider|^action=m2$/i },
      { id: "router", words: "attacks on routers and cameras", why: "an address meant for a router or a camera, sent to every web server on the internet", path: /\/boaform\/|\/hnap1\b|\/gponform\/|\/cgi-bin\/luci\/;stok=|\/goform\/|\/cgi-bin\/(?:nas_sharing|supervisor\/|mainfunction)/i, query: /next_file=netgear\.cfg|(?:^|[;=])\s{0,8}cd\s+\/tmp/i },
      { id: "traversal", words: "path traversal, to reach files outside the web site", why: "../ climbs out of the web site's folder, or one of the server's own files is named", raw: /%2e%2e|%252e|\.%2e|%2e\.|%c0%af|%c1%9c|%uff0e|\.\.(?:%2f|%5c|%252f)|%%32/i,
        path: /(?:\.\.[/\\;]+){2,}|\.\.;\/|\/etc\/(?:passwd|shadow)\b|\/proc\/self\/|[/\\]win\.ini$|\/web-inf\//i, query: /(?:\.\.[/\\]+){3,}|\/etc\/(?:passwd|shadow|hosts)\b|\/proc\/self\/|[/\\]win\.ini\b|boot\.ini\b|web-inf\/|php:\/\/(?:filter|input)|(?:file|expect|phar):\/\/\/?|c:\\windows\\|=[^\u0001]{0,100}\.\.[/\\]web\.config/i },
      { id: "sql", words: "SQL injection, to read or change the database", why: "pieces of a database command where the page expects a value",
        path: /\bunion(?:\s|\+|\/\*[^*]*\*\/)+(?:all(?:\s|\+)+)?select\b|'(?:\s|\+)+(?:or|and)(?:\s|\+)+\d+=\d/i,
        query: /\bunion(?:\s|\/\*[^*]{0,40}\*\/|\(){1,20}(?:all\s+|distinct\s+)?select(?:\s|\/\*[^*]{0,40}\*\/|\(){0,20}(?:null|\d|'|\(|@@|char\b|concat|\*|[\w.]{1,60}\s{0,5}(?:,|\(|from\b))|['")]\s{0,20}(?:or|and)\s{0,20}\(?\s{0,20}(?:'[^']{0,60}'?|\d{1,10})\s{0,20}(?:=|<|>|like\b)|\b(?:or|and)\s+(\d{1,10})\s*=\s*\1\b|waitfor\s+delay\s+|\b(?:sleep|pg_sleep|benchmark|randomblob)\s*\(\s*[\d(]|receive_message\s*\(|information_schema\b|xp_cmdshell|;\s*(?:(?:drop|truncate|alter)\s+(?:table|database)|insert\s+into|update\s+\w{1,60}\s+set|delete\s+from|exec(?:ute)?\s+\w|declare\s+@)|(?:extractvalue|updatexml|load_file)\s*\(|into\s+(?:out|dump)file|'\s*(?:--|#|;)\s*(?:$|\u0001)|@@version/i },
      { id: "command", words: "a command for the server in the address", why: "the request carries a command such as whoami", query: new RegExp("(?:^|[=;|&`\\n\\r(\\u0001])\\s{0,8}" + RUN + "|(?:^|\\u0001)(?:cmd|exec|command|execute|shell|run)=(?:id|dir|ls|pwd|ver|set|hostname|ps|env|(?:type|cat|ls|dir|echo|net|ping|cd|copy|del)\\s[^\\u0001]{1,300})\\s*(?:$|\\u0001)", "i") },
      { id: "script", words: "script injection (cross-site scripting)", why: "script put into an address, to run in another visitor's browser", path: /<[s]cript\b/i, query: /<[s]cript\b|<(?:img|svg|body|iframe)\b[^>]{0,200}\bon(?:error|load)\s*=|javascript:\s*(?:alert|eval|prompt|confirm)/i },
      { id: "private-files", words: "files that should never be public (.env, .git and copies of settings)", why: "settings, source code or copies of them, which often hold passwords",
        path: /(?:^|\/)\.(?:env|git|svn|hg|aws|ssh|bzr|kube|docker|htpasswd|npmrc|ds_store|bash_history|vscode)(?:$|[/.~_-])|\/(?:wp-config\.(?:php[.~_-]\w*|bak|txt|old)|web\.config(?:\.\w+)?|appsettings(?:\.\w+)?\.json|id_rsa|phpinfo\.php|actuator\/(?:env|heapdump)|(?:dump|database|backup|db)\.sql|sftp-config\.json|docker-compose\.ya?ml|credentials\.json)$/i },
      { id: "shell-names", words: "looking for web shells that others left", why: "the page has a name that known web shells use", path: new RegExp("/(?:cmd|shell\\d?|webshell|c99|r57|wso\\d*|b374k|alfa|alfanew|cmdasp|cmdjsp|aspxspy|antsword|godzilla|regeorg|neoreg|erroree{1,2}|errorew|errorff|aspnet_(?:www|client|iisstart)|supp0rt)\\." + EXT + "$", "i") },
    ];
    const SIGN = {};
    SIGNS.forEach((s, i) => { if (s) SIGN[s.id] = i; });
    // One pattern for all of them, so an ordinary address is tried once.
    const any = (key) => new RegExp(SIGNS.filter((s) => s && s[key]).map((s) => s[key].source.replace(/\\1\b/g, "\\d")).join("|"), "i");
    const ANY = { path: any("path"), raw: any("raw"), query: any("query") };
    function signOf(key, s) {
      if (!ANY[key].test(s)) return 0;
      for (let i = 1; i < SIGNS.length; i++) if (SIGNS[i][key] && SIGNS[i][key].test(s)) return i;
      return 0;
    }
    const LOOKUP = /(?:^|\u0001)(?:q|s|search|query|keywords?|term|text|title|subject)=[^\u0001;|`&]*$/i;
    function querySign(q) {
      const open = plain(q.indexOf("&") >= 0 ? q.replace(/&/g, "\u0001") : q, true), i = signOf("query", open);
      // Somebody searching a site for the word whoami is not an attack.
      if (i === SIGN.command && LOOKUP.test(open.slice(0, SIGNS[i].query.exec(open).index + 1))) return 0;
      return i;
    }

    // ---- the programs that ask
    const SCANNER = /\b(nikto|sqlmap|nessus|nmap|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|fuzz faster u fool|dirsearch|wfuzz|acunetix|netsparker|invicti|openvas|qualys|arachni|w3af|zgrab|masscan|zmap|burp ?suite|zaproxy|owasp zap|skipfish|whatweb|havij|jaeles|censysinspect|expanse|l9explore|l9tcpid|leakix|internet-measurement|morfeus|zmeu|projectdiscovery)\b/i;
    const SEARCH = /googlebot|google-inspectiontool|adsbot|mediapartners-google|bingbot|bingpreview|msnbot|slurp|duckduckbot|baiduspider|yandex|applebot|petalbot|sogou|exabot|facebookexternalhit|facebot|twitterbot|linkedinbot|pinterest|ahrefsbot|semrushbot|mj12bot|dotbot|ccbot|gptbot|claudebot|amazonbot|bytespider|ia_archiver|archive\.org_bot|seznambot|qwant/i;
    const PROBE = /uptimerobot|pingdom|statuscake|site24x7|nagios|check_http|zabbix|prtg|icinga|solarwinds|datadog|new ?relic|kube-probe|elb-healthchecker|googlehc|health[ +_-]?check|monit\/|uptime|haproxy|azure[ +]traffic[ +]manager|edge[ +]health[ +]probe|alwayson|route53|catchpoint|checkly|gomez|sitescope/i;
    const TOOL = /^(?:python|curl|wget|go-http-client|java\/|okhttp|libwww|lwp|perl|ruby|php\/|axios|node|aiohttp|httpie|winhttp|microsoft[ +]url|mozilla\/4\.0$|mozilla\/5\.0$)|powershell|antsword/i;
    const AGENT = { plain: 0, scanner: 1, search: 2, probe: 3, tool: 4, none: 5 };
    function agentOf(ua) {
      const s = ua.indexOf("+") >= 0 ? ua.replace(/\+/g, " ") : ua, scan = SCANNER.exec(s);
      const sort = !s ? AGENT.none : scan ? AGENT.scanner : SEARCH.test(s) ? AGENT.search : PROBE.test(s) ? AGENT.probe : TOOL.test(s) ? AGENT.tool : AGENT.plain;
      return { sort, name: scan ? own(scan[1]) : "", sign: /\$\{|%24%7b/i.test(s) && SIGNS[SIGN.log4shell].path.test(plain(s)) ? SIGN.log4shell : /\(\)\s*\{/.test(s) ? SIGN.shellshock : 0, twice: s.indexOf("Mozilla/5.0", 5) > 0 };
    }

    // ---- pages
    const SCRIPT = new RegExp("\\." + EXT + "(?:$|[/;])", "i"), LAST = /\.([a-z0-9]{1,8})$/i;
    const LOOKS = /^(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3)$/i;
    const FILES = /^(?:zip|7z|rar|gz|tgz|tar|bz2|xz|cab|bak|sql|bacpac|mdf|ldf|mdb|accdb|sqlite|db|dmp|pst|iso|vhdx?|exe|msi|pdf|docx?|xlsx?|pptx?|csv|txt|log|xml|json|rtf)$/i;
    const ARCHIVE = /\.(?:zip|7z|rar|gz|tgz|tar|bz2|xz|cab|bak|sql|bacpac|mdf|ldf|mdb|accdb|dmp|pst|iso|vhdx?)$/i;
    // Copies of a database or of mail, and packed files of the sort a site does not offer. Then where a site does offer files.
    const COPY = /\.(?:7z|rar|bak|sql|bacpac|mdf|ldf|mdb|accdb|dmp|pst|vhdx?)$/i, OFFERED = /\/(?:downloads?|files?|documents?|media|releases?|software|dist|pub)\//i;
    const SIGN_IN = /(?:^|[/_-])(?:log-?[io]n|logon|sign-?in|wp-login|user-?login|admin-?login|login_?check|j_security_check|j_spring_security_check|authenticate|auth\.owa|xmlrpc\.php)(?:$|[./;_-])/i;
    // Where a site keeps no script pages at all, where it seldom does, and where only its own maker's pages belong.
    const NEVER = /\/(aspnet_client|app_data|wp-content\/uploads|temp|tmp|\.well-known|fonts?)\//i;
    const SELDOM = /\/(uploads?|images?|img|pictures?|photos?|css|js|styles?|media|files?|attachments?|avatars?|userfiles|documents?|downloads?|cache|backups?|icons?)\//i;
    const MAKERS = /^\/(?:owa\/auth|ecp\/auth)\/(?!(?:.*\/)?(?:logon|logoff|signout\w*|errorfe|expiredpassword|frowny|getidtoken|redirsuiteserviceproxy|outlookcn|timeoutlogoff|killswitch)\.)|\/_layouts\/(?:1[4-9]\/)?/i;
    const PRETENDS = new RegExp("\\.(?:jpe?g|png|gif|txt|pdf|docx?|xlsx?)\\." + EXT + "$|\\." + EXT + ";\\.?\\w*$", "i");
    // Pages that programs post to as a matter of course.
    const SERVICE = /^\/(?:ews|autodiscover|_vti_bin|reportserver|clientwebservice|simpleauthwebservice|reportingwebservice|serversyncwebservice|dssauthwebservice|apiremoting30|certsrv|adfs|wsman|powershell|microsoft-server-activesync|mapi|oab|rpc)\//i;
    const KNOWN = /\/(?:wp-cron|xmlrpc|admin-ajax|admin-post|wp-login|wp-comments-post|wp-trackback)\.php$/i;
    // The addresses Google's and Microsoft's own crawlers come from. Reading a whole site is their job. A visitor that only
    // says it is one is treated like any other.
    const CRAWLER = /^(?:66\.249\.(?:6[4-9]|[78]\d|9[0-5])|40\.77\.167|157\.55\.39|207\.46\.13)\.\d{1,3}$/;
    const HOOK = /hook|callback|notif|ipn\b|\bapi|\/api|rpc|soap|service|webdav|sync|feed|import|export|cron|heartbeat|agent|gateway|push/i;
    const KIND = { other: 0, script: 1, look: 2, file: 3, signIn: 4 };
    const KINDS = ["Other pages", "Script pages (.aspx, .php, .jsp)", "Pictures, styles and scripts for the browser", "Documents and archives", "Sign-in pages"];

    // ---- counting. One of these for each log.
    function analysis(layoutOf) {
      const ips = new Map(), pages = new Map(), agents = new Map(), large = new Map(), answers = new Map();
      const now = { ip: null, page: null, sign: 0, signIn: false, gone: false }; // what was worked out about the last request
      let n = 0, from = 0, to = 0, ipId = 0, pageId = 0, agentCount = 0, refs = 0, prunedIps = 0, prunedPages = 0;

      // When there are too many of something, the ones seen least and with nothing against them go first.
      function prune(map, most, dull) {
        for (let least = 1; map.size > most / 2 && least < 1e6; least *= 4) for (const [k, v] of map) if (v.n <= least && dull(v)) map.delete(k);
        return 1;
      }
      function newIp(name) {
        if (ips.size >= MOST.ips) prunedIps += prune(ips, MOST.ips, (v) => !v.attacks && !v.login && !v.tool);
        name = own(name);
        const ip = { id: ++ipId, name, inside: INSIDE.test(name), n: 0, first: 0, last: 0, line: 0, sent: 0, gone: 0, goneFirst: 0, goneLast: 0, goneLine: 0, bits: 0, bits2: 0, assets: 0, robot: 0, tool: "", toolLine: 0, login: null, attacks: null, user: "" };
        ips.set(name, ip);
        return ip;
      }
      function newPage(path) {
        // IIS takes /Login.aspx and /login.aspx as one page.
        const low = path.toLowerCase(), same = layoutOf().sort !== "ncsa" && low !== path ? pages.get(low) : null;
        if (same) { if (pages.size < MOST.pages) pages.set(own(path), same); return same; }
        if (pages.size >= MOST.pages) prunedPages += prune(pages, MOST.pages, (v) => !v.ok);
        const open = plain(path).toLowerCase(), script = SCRIPT.test(open), end = LAST.exec(open), signIn = SIGN_IN.test(open);
        const place = !script ? null : NEVER.exec(open) || SELDOM.exec(open), page = { id: ++pageId, path: own(path), n: 0, script, kind: signIn ? KIND.signIn : script ? KIND.script : end && LOOKS.test(end[1]) ? KIND.look : end && FILES.test(end[1]) ? KIND.file : KIND.other,
          signIn, sign: signOf("path", open) || (ANY.raw.test(path) ? SIGN.traversal : 0), place: !place ? 0 : NEVER.test(open) ? 3 : 2, folder: place ? place[1] : "", makers: script && !place && MAKERS.test(open), pretends: script && PRETENDS.test(open), special: 0,
          ok: 0, okT: 0, okLine: 0, okBefore: 0, okIp: null, missed: 0, uses: null, many: false };
        if (/autodiscover\.json/.test(open)) page.special = SIGN.proxyshell;
        else if (/\/toolpane\.aspx/.test(open)) page.special = SIGN.toolshell;
        else if (/^\/owa\/auth\/current\/themes\/resources\/|^\/ecp\/[\w-]{1,30}\.(?:js|css|flt|png|gif|jpg)$/.test(open)) page.special = SIGN.proxylogon;
        else if (/\.aspx$/.test(open)) page.special = SIGN.viewstate;
        pages.set(own(layoutOf().sort !== "ncsa" ? low : path), page);
        if (low !== path && layoutOf().sort !== "ncsa") pages.set(page.path, page);
        return page;
      }
      // Attacks that only show from several parts of a request together.
      function together(page, r, agent) {
        const post = r.method === "POST";
        if (page.special === SIGN.proxylogon) return post ? SIGN.proxylogon : 0;
        if (page.special === SIGN.viewstate) return post && agent.twice ? SIGN["viewstate-tool"] : 0;
        if (page.special === SIGN.toolshell) return post && (/signout\.aspx/i.test(r.ref) || /[?&=/]toolpane\.aspx/i.test(plain(r.query)) || (layoutOf().user && !r.user)) ? SIGN.toolshell : 0;
        const whole = (plain(r.page) + "?" + plain(r.query, true)).toLowerCase(), after = whole.slice(whole.indexOf("autodiscover.json"));
        return /\/powershell|\/mapi\/|\/ecp\/|\/ews\/|email=autodiscover\//.test(after) ? SIGN.proxyshell : 0;
      }
      const strange = (s) => s.length > 5 && (s.indexOf("${") >= 0 || s.indexOf("%24%7") >= 0) && SIGNS[SIGN.log4shell].path.test(plain(s));

      function attacked(ip, sign, r, line, times) {
        const all = ip.attacks || (ip.attacks = new Map()), good = r.status >= 200 && r.status < 300, broke = r.status >= 500;
        let a = all.get(sign);
        if (!a) all.set(sign, (a = { n: 0, ok: 0, broke: 0, moved: 0, unknown: 0, first: r.t, last: r.t, line, page: "", query: "", score: -1, user: "" }));
        const k = times || 1;
        a.n += k;
        if (good) a.ok += k; else if (broke) a.broke += k; else if (r.status >= 300 && r.status < 400) a.moved += k; else if (!r.status) a.unknown += k;
        if (r.t && (r.t < a.first || !a.first)) a.first = r.t;
        if (r.t > a.last) a.last = r.t;
        const score = good ? 3 : broke ? 2 : !r.status ? 1 : 0;
        if (score > a.score) { a.score = score; a.page = own(cut(r.page || r.said || "", 600)); a.query = own(cut(r.query, 1200)); a.status = r.status; }
        if (r.user && !a.user) a.user = own(r.user);
      }

      // A script page that answered. Who used it is kept while they are few.
      function used(page, ip, r, line, agent, command) {
        if (!page.ok++) { page.okT = r.t; page.okLine = line; page.okBefore = n - 1; page.okIp = ip; page.okRef = !!r.ref; }
        if (!page.uses) page.uses = new Map();
        let u = page.uses.get(ip);
        if (!u) {
          if (page.uses.size >= (page.place === 3 ? MOST.usesOdd : MOST.uses)) {
            if (!page.many) {
              page.many = true;
              // Many people use it, so a command sent to it was a try and not a way in.
              if (page.place !== 3) { for (const [who, x] of page.uses) if (x.commands) attacked(who, SIGN.command, { ...x.command, t: x.first }, x.commandLine, x.commands); page.uses.clear(); }
            }
            return false;
          }
          page.uses.set(ip, (u = { n: 0, posts: 0, first: r.t, last: r.t, line, sent: 0, came: 0, self: 0, tool: 0, commands: 0, command: null, commandLine: 0, user: "" }));
        } else if (page.many && page.place !== 3) return false;
        const post = r.method === "POST";
        u.n++;
        u.sent += r.sent;
        // For a page that is posted to, the times are of the posts.
        if (post && !u.posts++) { u.first = u.last = r.t; u.line = line; }
        if (post || command || !u.posts) { if (r.t && r.t < u.first) u.first = r.t; if (r.t > u.last) u.last = r.t; }
        if (command) { u.commands++; if (!u.command) { u.command = { page: own(r.page), query: own(cut(r.query, 1200)), status: r.status, user: "", said: "" }; u.commandLine = line; } }
        if (r.ref) { if (plain(r.ref).toLowerCase().split("?")[0].endsWith(plain(page.path).toLowerCase())) u.self++; else u.came++; }
        if (agent.sort === AGENT.tool || agent.sort === AGENT.none || agent.sort === AGENT.scanner) u.tool++;
        if (agent.sort === AGENT.probe || agent.sort === AGENT.search) u.robot = true;
        if (r.user && !u.user) u.user = own(r.user);
        return true;
      }

      // Tries at a sign-in page. What a wrong password looks like depends on the site: a 401, or the same page again (200).
      function signedIn(ip, page, r, line) {
        const l = ip.login || (ip.login = { n: 0, same: 0, refused: 0, moved: 0, wrong: 0, first: r.t, last: r.t, line, page, afterSame: 0, afterRefused: 0, slot: 0, inSlot: 0, most: 0, user: "" });
        l.n++;
        if (r.t && r.t < l.first) l.first = r.t;
        if (r.t > l.last) l.last = r.t;
        const slot = Math.floor(r.t / 600);
        if (slot !== l.slot) { l.slot = slot; l.inSlot = 0; }
        if (++l.inSlot > l.most) l.most = l.inSlot;
        const s = r.status, good = (s >= 200 && s < 300) || (s >= 300 && s < 400);
        if (good && l.refused >= 10 && !l.afterRefused) { l.afterRefused = r.t; l.user = r.user ? own(r.user) : ""; }
        if (s >= 300 && s < 400) { l.moved++; if (l.same >= 10 && !l.afterSame) l.afterSame = r.t; }
        else if (s >= 200 && s < 300) l.same++;
        else if (s >= 400 && s < 500) l.refused++;
      }

      function see(r, line) {
        n++;
        const t = r.t, s = r.status;
        if (t) { if (t < from || !from) from = t; if (t > to) to = t; }
        const ip = ips.get(r.host) || newIp(r.host), page = pages.get(r.page) || newPage(r.page);
        let agent = agents.get(r.ua);
        if (!agent) { if (agents.size >= MOST.agents) agents.clear(); agents.set(own(r.ua), (agent = agentOf(r.ua))); agentCount++; }
        if (!ip.n++) { ip.first = ip.last = t; ip.line = line; } else { if (t && t < ip.first) ip.first = t; if (t > ip.last) ip.last = t; }
        ip.sent += r.sent;
        if (r.ref) refs++;
        page.n++;
        const key = r.level || s;
        answers.set(key, (answers.get(key) || 0) + 1);
        const good = s >= 200 && s < 300, gone = s === 404 || s === 403 || s === 410 || r.gone;
        if (page.kind === KIND.look && (good || s === 304)) ip.assets++;
        if (agent.sort === AGENT.search || agent.sort === AGENT.probe) ip.robot++;
        else if (agent.sort === AGENT.scanner && !ip.tool) { ip.tool = agent.name; ip.toolLine = line; }
        if (gone) {
          if (!ip.gone++) { ip.goneFirst = t; ip.goneLine = line; }
          ip.goneLast = t;
          // How many different pages, near enough: each one sets one of 64 bits.
          if (ip.bits !== -1 || ip.bits2 !== -1) {
            const what = r.page || r.said;
            let h = 7;
            for (let i = 0; i < what.length; i++) h = (Math.imul(h, 31) + what.charCodeAt(i)) | 0;
            h ^= h >>> 15; h = Math.imul(h, 0x2c1b3c6d); h ^= h >>> 12;
            if (h & 32) ip.bits |= 1 << (h & 31); else ip.bits2 |= 1 << (h & 31);
          }
          if (!page.ok) page.missed++;
        }
        let sign = page.sign || (r.query ? querySign(r.query) : 0) || agent.sign || (page.special ? together(page, r, agent) : 0);
        if (!sign && (strange(r.ref) || strange(r.user) || strange(r.said))) sign = SIGN.log4shell;
        if (r.forged) sign = SIGN.proxylogon;
        if (page.script && (r.method === "PUT" || r.method === "MOVE")) sign = SIGN.upload;
        const command = sign === SIGN.command, name = sign === SIGN["shell-names"];
        let kept = false;
        if (page.script && good && r.method !== "HEAD" && r.method !== "OPTIONS" && sign !== SIGN.upload) kept = used(page, ip, r, line, agent, command);
        if (sign && !((command || name) && kept)) attacked(ip, sign, r, line);
        const signIn = page.signIn && r.method === "POST";
        if (signIn) signedIn(ip, page, r, line);
        else if (page.signIn && ip.login && /(?:^|&)reason=2(?:&|$)/.test(r.query)) ip.login.wrong++;   // Outlook on the web says so this way
        if (r.sent >= 1e7 && good) {
          let b = large.get(page);
          if (!b && large.size < MOST.big) large.set(page, (b = new Map()));
          if (b) {
            let x = b.get(ip);
            if (!x && b.size < 12) b.set(ip, (x = { n: 0, sent: 0, first: t, last: t, line, user: "" }));
            if (x) { x.n++; x.sent += r.sent; if (t > x.last) x.last = t; if (r.user) x.user = own(r.user); }
          }
        }
        now.ip = ip; now.page = page; now.sign = sign; now.signIn = signIn; now.gone = gone;
      }

      // ---- what it comes to
      function finish(file, layout, notes) {
        const events = [], left = [], shells = new Map(), byIp = new Map(), fresh = new Map();
        const mark = (ip) => { let m = byIp.get(ip.id); if (!m) byIp.set(ip.id, (m = { signs: new Map(), refused: null, scan: null, login: null, big: null, bigFrom: 0 })); return m; };
        const at = (line) => `${file}, first on line ${count(line)}`;
        const side = (ip) => (!ip.name ? "an address the log does not give" : ip.inside ? "an address inside the network" : "an internet address");
        const add = (e) => { const { ip, t, first, line, ...rest } = e; if (!(t > 0)) return null; const ev = { t, kind: "", what: "", who: "", path: "", page: "", host: ip.name, detail: "", from: at(line), count: 0, first: first || t, sign: "", level: "low", ...rest }; if (layout.local) ev.local = true; events.push(ev); return ev; };
        const few = (all, most, words) => { if (all.length > most) left.push(`${count(all.length - most)} more ${words} are counted here and not listed.`); return all.slice(0, most); };
        const everyone = [...ips.values()], known = ipId, linked = refs > n * 0.02; // whether the log says where requests came from

        // A log behind a load balancer has its address on nearly every line.
        const busiest = everyone.reduce((a, b) => (b.n > a.n ? b : a), { n: 0 });
        const behind = !layout.via && busiest.inside && n >= 1000 && busiest.n > n * 0.8 && agentCount >= 20 ? busiest : null;
        if (behind) notes.push(`${Math.round((busiest.n / n) * 100)}% of the requests come from ${busiest.name}, which is probably a load balancer or a proxy in front of the server. The visitors' own addresses are then not in this log, and signs that depend on one address mean little.`);

        // Script pages that look like a way in.
        const partWay = (p) => p.okBefore >= 100 && p.okT - from >= 3600;
        const rare = (p) => !behind && known >= 10 && !p.many && !!p.uses && p.uses.size <= 3;
        const seen = new Set(), scripts = [], found = [], newer = [];
        for (const p of pages.values()) if (p.script && p.ok && !seen.has(p.id)) { seen.add(p.id); scripts.push(p); }
        for (const p of scripts) {
          if (!p.uses) continue;
          const name = p.sign === SIGN["shell-names"] || p.sign === SIGN.toolshell || p.sign === SIGN.edge, few3 = rare(p), late = partWay(p);
          let any = false;
          for (const [ip, u] of p.uses) {
            if (!(u.posts || u.commands || p.place === 3 || name)) continue;
            const why = [];
            let strong = 0, weak = 0;
            if (u.commands) { strong += 4; why.push("its address carried commands"); }
            if (p.place === 3) { strong += 3; why.push(`it sits in ${p.folder}, where a web site keeps no pages`); }
            else if (p.place === 2 && !p.many && p.uses.size <= 5) { strong += 3; why.push(`it sits in the ${p.folder} folder, which is for files and not pages`); }
            else if (p.makers && few3) { strong += /^\/_layouts|\/_layouts\//i.test(p.path) ? 1 : 3; why.push("it sits among the pages Microsoft ships, and is not one that is usually asked for there"); }
            if (name) { strong += 3; why.push("known web shells use its name"); }
            if (p.pretends) { strong += 3; why.push("its name is made to look like another kind of file"); }
            if (few3) { weak++; why.push(p.uses.size === 1 ? `no other address of ${count(known)} ever got it to answer` : `only ${p.uses.size} addresses of ${count(known)} ever got it to answer`); }
            if (late && few3) { weak++; why.push(`it first answered at ${stamp(p.okT)}, part way through the log`); }
            if (p.missed && few3) { weak++; why.push(`it was not there before that (${plural(p.missed, "request")} not found)`); }
            if (linked && !u.came && !u.self && u.posts) { weak++; if (weak + strong < 7) why.push("nobody came to it from another page"); }
            if (u.robot && u.posts) { weak++; why.push("the visitor calls itself a search engine or a monitoring service, which read pages and do not send data to them"); }
            if (u.tool > u.n / 2) { weak++; why.push("a tool asked and not a browser"); }
            if (!ip.assets) weak++;
            if (SERVICE.test(p.path) || KNOWN.test(p.path) || p.signIn || (strong < 3 && u.came)) weak = 0;
            else if (!strong) weak -= (HOOK.test(p.path) ? 2 : 0) + (/\.asmx/i.test(p.path) ? 1 : 0);
            // Without a strong reason it takes more, and more still from inside, where programs post to each other all day.
            const total = strong + weak;
            if (strong >= 3 ? total < 3 : !few3 || !u.posts || total < (ip.inside ? 5 : 3)) continue;
            // A monitoring service that posts to a page made for asking whether the site is up.
            if (strong < 3 && u.robot && /\/(?:health\w*|status|ping|alive|monitor\w*|heartbeat)(?:\.\w+)?$/i.test(p.path)) continue;
            // An attack on that very page has an event of its own, which says more.
            if (strong < 3 && [...(ip.attacks || [])].some(([, a]) => a.page === p.path)) continue;
            any = true;
            found.push({ p, ip, u, why, total, level: strong >= 3 ? (total >= 5 && (!ip.inside || u.commands) ? "high" : "medium") : total >= 5 && !ip.inside ? "medium" : "low" });
          }
          // A new page nobody used in that way. Most of a site's pages are new to a log of one day, so it takes several reasons.
          if (!any && few3 && late && p.okIp && !SERVICE.test(p.path) && !KNOWN.test(p.path)) {
            const reasons = (p.place ? 2 : 0) + (p.missed ? 2 : 0) + (p.makers || p.pretends ? 1 : 0) + (linked && !p.okRef ? 1 : 0) + (p.okIp.assets ? 0 : 1);
            if (reasons >= 3) newer.push({ p, reasons });
          }
        }
        found.sort((a, b) => b.total - a.total || a.u.first - b.u.first);
        for (const { p, ip, u, why, level } of few(found, MOST.shells, "pages used like a web shell")) {
          const did = [u.posts ? plural(u.posts, "request") + " sent data to it and " + (u.posts === 1 ? "was" : "were") + " answered OK" : u.commands ? "" : "it answered " + plural(u.n, "request") + ", with nothing sent to it", u.commands ? plural(u.commands, "command") + " in its address" : ""].filter(Boolean).join(", ");
          const sample = u.command ? ` (${cut(maskQuery(u.command.query), 80)})` : "";
          const ev = add({ ip, t: u.last, first: u.first, line: u.commands && !u.posts ? u.commandLine : u.line, kind: "web-shell", what: level === "low" ? "Web page that almost nobody else used was sent data" : "Web page used like a web shell", who: u.user || "", page: cut(maskPath(p.path), 300),
            detail: `${maskPath(cut(p.path, 120))}: ${did}${sample}. Why it stands out: ${why.join("; ")}` + (level === "low" ? ". A page that one partner or program posts to looks the same" : level === "medium" ? ". Read the file itself to be sure" : ""), count: u.posts + (u.posts ? 0 : u.commands || u.n), sign: "web-shell", level });
          if (!ev) continue;
          if (!shells.has(p.id)) shells.set(p.id, new Map());
          shells.get(p.id).set(ip.id, ev);
        }
        // A command sent to a page that turned out not to be one of those was a try.
        for (const p of scripts) if (p.uses) for (const [ip, u] of p.uses) if (u.commands && !(shells.has(p.id) && shells.get(p.id).has(ip.id))) attacked(ip, SIGN.command, { ...u.command, t: u.first }, u.commandLine, u.commands);
        newer.sort((a, b) => b.reasons - a.reasons || a.p.okT - b.p.okT);
        for (const { p } of few(newer, MOST.fresh, "script pages that first answered part way through the log")) {
          const ip = p.okIp, u = p.uses.get(ip), extra = [p.place ? `it sits in the ${p.folder} folder` : "", p.missed ? `${plural(p.missed, "request")} for it before that ${p.missed === 1 ? "was" : "were"} not found` : "", linked && !p.okRef ? "not reached from another page" : ""].filter(Boolean);
          const ev = add({ ip, t: p.okT, line: p.okLine, kind: "web-new-page", what: "Script page answered for the first time part way through the log", who: (u && u.user) || "", page: cut(maskPath(p.path), 300),
            detail: `${maskPath(cut(p.path, 160))}, first asked for by ${ip.name}, ${side(ip)}${extra.length ? "; " + extra.join("; ") : ""}; ${plural(p.n, "request")} in all. It can be new, or only seldom used`, count: p.n, sign: "web-new-page", level: p.place || p.missed ? "medium" : "low" });
          if (ev) fresh.set(p.id, { ev, ip: ip.id });
        }

        // Scans. A search engine follows old links to pages that have gone, and a probe asks for one page for ever.
        const bitsOf = (ip) => { let c = 0; for (let v of [ip.bits, ip.bits2]) for (v >>>= 0; v; v = (v & (v - 1)) >>> 0) c++; return c; };
        const robots = everyone.filter((ip) => ip.robot > ip.n / 2 && !ip.attacks && ip.gone >= 100);
        const scans = everyone.filter((ip) => ip !== behind && ip.name && (ip.tool || (ip.gone >= 100 && bitsOf(ip) >= 30 && ip.gone >= ip.n * 0.2 && !(ip.robot > ip.n / 2 && !ip.attacks)))).sort((a, b) => b.gone - a.gone || b.n - a.n || a.id - b.id);
        const refused = (ip) => [...(ip.attacks || [])].filter(([, a]) => !a.ok && !a.broke && !a.unknown);
        for (const ip of few(scans, MOST.scans, "addresses that scanned the site")) {
          const tries = refused(ip), many = ip.gone >= 100, different = bitsOf(ip);
          const said = [many || !ip.tool ? `${count(ip.gone)} of its ${plural(ip.n, "request")} were for pages that are not there or not allowed, at least ${different} different ones` : plural(ip.n, "request") + (ip.gone ? `, ${count(ip.gone)} for pages that are not there or not allowed` : ""),
            ip.tool ? `the program calls itself ${ip.tool}` : "", tries.length ? `among them attacks that were all refused: ${tries.map(([i]) => SIGNS[i].words.replace(/, to .*$| \(\.env.*$/, "")).join(", ")}` : "", ip.inside ? "an address inside the network, so ask whether it is the company's own scanner" : "any web server on the internet is scanned, so it matters only for what came after"].filter(Boolean);
          const ev = add({ ip, t: many && !ip.tool ? ip.goneLast : ip.last, first: many && !ip.tool ? ip.goneFirst : ip.first, line: many ? ip.goneLine : ip.toolLine, kind: "web-scan", what: "Web site scanned for pages and holes", detail: said.join("; "), count: ip.n, sign: "web-scan", level: "low" });
          if (ev) { const m = mark(ip); m.scan = ev; m.refused = ev; }
        }
        if (robots.length) notes.push(`${plural(robots.length, "address", "addresses")} that ${robots.length === 1 ? "calls itself a search engine or a monitoring service was" : "call themselves search engines or monitoring services were"} told "not found" 100 times or more. That is usual for them and is not listed, but the name comes from the request and can be made up.`);

        // Attacks. Those with an answer that could mean something come one by one, the rest of an address as one.
        const tried = [], dull = [];
        for (const ip of everyone) {
          if (!ip.attacks) continue;
          for (const [i, a] of ip.attacks) if (a.ok || a.broke || a.unknown) tried.push({ ip, i, a });
          if (!(byIp.has(ip.id) && byIp.get(ip.id).refused)) { const all = refused(ip); if (all.length) dull.push({ ip, all, n: all.reduce((k, [, a]) => k + a.n, 0) }); }
        }
        const rank = ({ i, a }) => (a.ok ? 4 : a.broke ? 2 : 1) + (SIGNS[i].sure ? 3 : 0);
        tried.sort((x, y) => rank(y) - rank(x) || y.a.n - x.a.n || x.ip.id - y.ip.id || x.i - y.i);
        for (const { ip, i, a } of few(tried, MOST.attacks, "kinds of attack from one address")) {
          const s = SIGNS[i], rest = a.n - a.ok - a.broke - a.unknown - a.moved, page = a.page.startsWith("/") || a.query ? maskUrl(a.page, a.query) : maskText(a.page);
          const told = [a.ok ? `${count(a.ok)} answered OK (2xx)` : "", a.broke ? `${count(a.broke)} met a server error (5xx)` : "", a.moved ? `${count(a.moved)} sent to another page` : "", rest > 0 ? `${count(rest)} refused` : "", a.unknown ? `${count(a.unknown)} with no answer in this log` : ""].filter(Boolean).join(", ");
          const ev = add({ ip, t: a.last, first: a.first, line: a.line, kind: "web-attack", what: "Web attack: " + s.words, who: a.user, page: cut(maskPath(a.page), 300),
            detail: `${s.why[0].toUpperCase() + s.why.slice(1)}. ${plural(a.n, "request")} from ${side(ip)}: ${told}. ` + (a.ok ? "OK means a page came back, not that the attack worked. " : a.broke ? "An error can mean that it reached the program. " : "") + `For example ${tidy(page, 140)}`,
            count: a.n, ok: a.ok, errors: a.broke, sign: s.id, level: a.ok ? (s.sure ? "high" : ip.inside ? "low" : "medium") : s.sure && layout.says && layout.sort === "exchange" ? "high" : a.broke && s.sure ? "medium" : "low" });
          if (ev) mark(ip).signs.set(i, ev);
        }
        dull.sort((x, y) => y.n - x.n || x.ip.id - y.ip.id);
        if (dull.length > MOST.refused) notes.push(`${count(dull.length - MOST.refused)} more addresses sent attack requests that were all refused. Every web server on the internet gets these, so they are counted and not listed.`);
        for (const { ip, all, n: k } of dull.slice(0, MOST.refused)) {
          const first = all.reduce((x, [, a]) => (a.first && a.first < x.first ? a : x), all[0][1]), last = all.reduce((x, [, a]) => Math.max(x, a.last), 0);
          const ev = add({ ip, t: last, first: first.first, line: first.line, kind: "web-attack", what: "Web attacks tried, all refused", page: all.length === 1 ? cut(maskPath(first.page), 300) : "",
            detail: `${plural(k, "request")} from ${side(ip)}, none answered with a page: ${all.map(([i]) => SIGNS[i].words).join("; ")}`, count: k, ok: 0, errors: 0, sign: "refused", level: "low" });
          if (ev) mark(ip).refused = ev;
        }

        // Guessing at a sign-in page.
        const guesses = [];
        for (const ip of everyone) {
          const l = ip.login;
          if (!l || l.n < 20 || ip === behind) continue;
          // Which answer means "wrong": a refusal if there are any to speak of, else the same page again, else what Outlook says.
          const byRefusal = l.refused >= 10, wrong = byRefusal ? l.refused : l.wrong ? l.wrong : l.same, right = byRefusal ? l.same + l.moved : l.wrong ? Math.max(0, l.n - l.wrong) : l.moved, blind = !byRefusal && !l.wrong && (!l.moved || !l.same);
          if (blind ? (l.moved && !/auth\.owa/i.test(l.page.path) ? l.most < 60 : l.most < 30 && l.n < 500) : wrong < 15 || wrong < right * 2) continue;
          guesses.push({ ip, l, wrong, blind, after: byRefusal ? l.afterRefused : l.afterSame });
        }
        guesses.sort((a, b) => !!b.after - !!a.after || b.l.n - a.l.n || a.ip.id - b.ip.id);
        for (const { ip, l, wrong, blind, after } of few(guesses, MOST.logins, "addresses that guessed passwords")) {
          const ev = add({ ip, t: l.last, first: l.first, line: l.line, kind: "web-login", what: after ? "Passwords guessed on a web sign-in page, then an answer like a sign-in" : "Passwords guessed on a web sign-in page", who: after ? l.user : "", page: cut(maskPath(l.page.path), 300),
            detail: `${plural(l.n, "try", "tries")} at ${maskPath(cut(l.page.path, 120))} from ${side(ip)}, up to ${count(l.most)} in ten minutes` + (blind ? "; every answer looks the same, so the log does not show whether one worked" : `; ${count(wrong)} look like a wrong password`) +
              (after ? `; at ${stamp(after)} one was answered the way a sign-in that works is` : "") + (ip.inside ? "; a program with an old password does the same" : "; many people behind one address can look the same"), count: l.n, after: after || 0, sign: "web-login", level: after ? (ip.inside ? "medium" : "high") : ip.inside || blind ? "low" : "medium" });
          if (ev) mark(ip).login = ev;
        }

        // Data taken out.
        if (layout.sent) {
          const totals = everyone.filter((ip) => ip.sent > 0).map((ip) => ip.sent).sort((a, b) => a - b), middle = totals.length >= 10 ? totals[totals.length >> 1] : 0, out = [], had = new Set(), shellUsers = new Set([...shells.values()].flatMap((m) => [...m.keys()]));
          for (const [p, b] of large) {
            if (b.size > 2) continue; // many people fetch it: a download the site offers
            for (const [ip, x] of b) {
              const packed = ARCHIVE.test(p.path), odd = packed && (COPY.test(p.path) || NEVER.test(p.path) || /\/uploads?\//i.test(p.path));
              if (ip === behind || (ip.inside && !odd)) continue;
              if (x.sent < 1e8 && !(packed && b.size === 1 && known >= 10 && (odd || !OFFERED.test(p.path)))) continue;
              const rest = known >= 10 && b.size === 1 ? "no other address fetched it" : "";
              out.push({ ip, t: x.last, first: x.first, line: x.line, n: x.n, sent: x.sent, who: x.user, page: p.path, id: p.id, packed, odd, detail: `${size(x.sent)} of ${maskPath(cut(p.path, 160))} went to ${ip.name}, ${side(ip)}, in ${plural(x.n, "answer")}${rest ? "; " + rest : ""}` });
              had.add(ip);
            }
          }
          for (const ip of everyone) {
            if (had.has(ip) || ip.inside || ip === behind || CRAWLER.test(ip.name) || ip.sent < 2.5e8 || ip.sent < middle * 50) continue;
            out.push({ ip, t: ip.last, first: ip.first, line: ip.line, n: ip.n, sent: ip.sent, who: "", page: "", id: 0, packed: false, odd: false, detail: `${size(ip.sent)} went to ${ip.name}, ${side(ip)}, in ${plural(ip.n, "answer")}` + (middle ? `; half of all addresses got less than ${size(middle)}` : "") + "; many people can sit behind one address" });
          }
          out.sort((a, b) => b.sent - a.sent || a.ip.id - b.ip.id);
          for (const o of few(out, MOST.large, "large downloads")) {
            const ev = add({ ip: o.ip, t: o.t, first: o.first, line: o.line, kind: "web-big", what: o.packed ? "Archive or database copy fetched through the web site" : "Large amount sent out through the web site", who: o.who, page: cut(maskPath(o.page), 300), detail: o.detail, count: o.n, sent: o.sent, sign: "web-big", level: shellUsers.has(o.ip.id) ? "high" : o.odd && !o.ip.inside ? "medium" : "low" });
            if (ev) { const m = mark(o.ip); m.big = m.big || new Map(); m.big.set(o.id, ev); }
          }
        }
        if (left.length) notes.push(...left);
        events.sort((a, b) => a.t - b.t || a.first - b.first || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0) || (a.what < b.what ? -1 : 1));

        // Lists.
        const lists = [], list = (title, rows) => { if (rows.length) lists.push({ title, who: "", from: file, t: to, rows: rows.slice(0, MOST.rows) }); };
        list("Addresses with the most requests", everyone.filter((ip) => ip.name).sort((a, b) => b.n - a.n || a.id - b.id).slice(0, 50).map((ip) => ({ text: `${tidy(ip.name, 60)}: ${plural(ip.n, "request")}`,
          note: [ip.inside ? "Inside the network" : "On the internet", ip.first ? `${stamp(ip.first)} to ${stamp(ip.last)}` : "", layout.sent ? size(ip.sent) + " sent" : "", ip.gone ? count(ip.gone) + " not found or not allowed" : "", ip.tool ? "calls itself " + ip.tool : ip.robot > ip.n / 2 ? "calls itself a search engine or a monitoring service" : ""].filter(Boolean).join(", ") })));
        const all = new Map();
        for (const p of pages.values()) if (p.path) all.set(p.id, p);
        list("Pages asked for most", [...all.values()].sort((a, b) => b.n - a.n || a.id - b.id).slice(0, 50).map((p) => ({ text: `${tidy(maskPath(p.path), 200)}: ${plural(p.n, "time")}`, note: KINDS[p.kind] })));
        list(layout.says ? "How serious the messages are" : "How the server answered", [...answers].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${answerWords(k)}: ${count(v)}`));
        list("Script pages that first answered part way through the log, for three addresses at most", scripts.filter((p) => partWay(p) && rare(p) && p.okT).sort((a, b) => b.okT - a.okT).map((p) => ({ text: `${tidy(maskPath(p.path), 200)}, first at ${stamp(p.okT)}`, note: `Asked for by ${p.okIp.name}, ${plural(p.n, "request")} in all${p.missed ? ", not found before that" : ""}` })));
        if (prunedIps) notes.push("The log has too many different addresses to keep them all, so those seen only a few times are not counted one by one.");
        if (prunedPages) notes.push("The log asks for too many different pages to keep them all, so the counts of the least used ones can be low.");
        if (events.some((e) => e.kind === "web-attack" && e.ok)) notes.push("An answer of 200 means that the server sent a page back. It does not show that an attack worked: look at what the server did in the minutes after.");
        return { events, lists, marks: { shells, byIp, fresh } };
      }
      return { see, now, finish, get n() { return n; }, get from() { return from; }, get to() { return to; } };
    }

    // ---- answers in plain words
    const ANSWERS = { 0: "No answer recorded", 100: "Carry on", 101: "Changed protocol", 200: "OK", 201: "Made", 202: "Accepted", 204: "OK, nothing to send", 206: "Part of a file", 207: "Several answers", 241: "Answer used by an attack tool", 301: "Moved for good", 302: "Sent to another page", 303: "Sent to another page", 304: "Not changed since last time", 307: "Sent to another page", 308: "Moved for good",
      400: "Bad request", 401: "Sign-in needed", 403: "Not allowed", 404: "Not found", 405: "Kind of request not allowed", 406: "Not acceptable", 408: "Took too long to ask", 409: "Conflict", 410: "Gone", 411: "Length missing", 412: "Condition not met", 413: "Too much was sent", 414: "Address too long", 415: "Wrong kind of data", 416: "No such part of the file", 422: "Could not be used", 429: "Too many requests", 431: "Headers too long", 440: "Session ended", 444: "Closed without an answer", 499: "Visitor gave up waiting",
      500: "Server error", 501: "Not supported", 502: "Bad answer from the server behind", 503: "Not available", 504: "Server behind took too long", 505: "HTTP version not supported" };
    const REASONS = { appoffline: "Site switched off after errors", apppooltimer: "Site too busy to answer", appshutdown: "Site was stopping", badrequest: "Bad request", client_reset: "Visitor closed the connection", connection_abandoned_by_apppool: "Site stopped while answering", connection_abandoned_by_reqqueue: "Site stopped before answering",
      connection_dropped: "Visitor went away", connlimit: "Too many connections", disabled: "Site switched off", entitytoolarge: "Too much was sent", fieldlength: "Header too long", forbidden: "Not allowed", header: "Bad header", hostname: "Bad site name", internal: "Server error", "invalid_cr/lf": "Bad line ends", queuefull: "Site too busy to answer", requestlength: "Request too long",
      timer_apppool: "Waited too long for the site", timer_connectionidle: "Idle connection closed", timer_entitybody: "Request came too slowly", timer_headerwait: "Request came too slowly", timer_minbytespersecond: "Visitor read too slowly", timer_reqqueue: "Waited too long for the site", timer_response: "Answer took too long", url: "Bad address", url_length: "Address too long", verb: "Bad kind of request", "version_n/s": "HTTP version not supported" };
    const LEVELS = { emerg: "Emergency", alert: "Alert", crit: "Critical", error: "Error", warn: "Warning", notice: "Notice", info: "Information", debug: "Detail" };
    function answerWords(key) {
      if (key === "odd") return "Could not be read";
      if (typeof key === "number" || /^\d+$/.test(key)) { const words = ANSWERS[key] || (key < 200 ? "Carry on" : key < 300 ? "OK" : key < 400 ? "Sent elsewhere" : key < 500 ? "Refused" : "Server error"); return +key ? key + " " + words : words; }
      const low = key.toLowerCase();
      return LEVELS[low] || (REASONS[low] ? `${REASONS[low]} (${tidy(key, 40)})` : tidy(key, 60));
    }

    // ---- reading. each(r, line number, where it starts, whether it could be read) is told about every line.
    function reading(where, layout, each) {
      const work = analysis(() => layout), r = record(), notes = [], first = layout, feed = feeder(lines);
      let number = 0, odd = 0, extra = 0, changes = 0, tabs = !/^(?:w3c|httperr)$/.test(layout.sort), date = "", any = { sent: false, took: false, ua: false, via: false, ref: false };
      const mix = () => { for (const k of Object.keys(any)) if (layout[k]) any[k] = true; };
      mix();
      function lines(text, bytes, at) {
        // One byte is one letter in almost every block, and then a place in the text is a place in the file.
        const same = text.length === bytes.length;
        for (let a = 0, b = 0, e = 0; a < text.length; a = e + 1) {
          const start = at + (same ? a : b);
          e = text.indexOf("\n", a);
          if (e < 0) e = text.length;
          if (!same) { b = bytes.indexOf(10, b) + 1; if (!b) b = bytes.length; }
          number++;
          const stop = e > a && text.charCodeAt(e - 1) === 13 ? e - 1 : e;
          if (stop === a) continue;
          const c = text.charCodeAt(a);
          if (c === 35 || (c === 0xfeff && text.charCodeAt(a + 1) === 35)) { comment(text.slice(c === 35 ? a : a + 1, Math.min(stop, a + 8000)), start); continue; }
          const line = text.slice(c === 0xfeff ? a + 1 : a, stop);
          if (!tabs) { tabs = true; if (line.indexOf(" ") < 0 && line.indexOf("\t") > 0) layout.sep = "\t"; }
          r.said = r.level = ""; r.gone = r.forged = false;
          if (line.length <= MOST.line && layout.parse(line, r)) {
            work.see(r, number);
            if (each) each(r, number, start, 0, work.now);
          } else {
            if (layout.header && layout.header(line)) continue;
            // An error log's message can go on over the lines below it.
            if (layout.sort === "errors") extra++; else odd++;
            if (each) each(null, number, start, layout.sort === "errors" ? 2 : 1, null);
          }
        }
      }
      function comment(line, start) {
        const day = /^#Date:\s*(\d{4}-\d\d-\d\d)/i.exec(line), names = /^#Fields:\s*(.*)$/i.exec(line);
        if (day) date = day[1];
        if (!names) return;
        const fields = names[1].trim().split(layout.sort === "exchange" ? "," : /\s+/), low = fields.map((n) => n.toLowerCase());
        const next = layout.sort === "exchange" ? exchange(fields, layout.kind) : isWeb(low) ? w3c(fields, date) : null;
        if (!next) return;
        if (next.names !== layout.names) { if (work.n) changes++; } else if (low.includes("date")) return; // IIS writes its list again each time it starts
        next.sep = layout.sep;
        layout = next;
        tabs = layout.sort === "exchange";
        mix();
        if (each) each(null, number, start, -1, null, layout);
      }
      return {
        push: feed.push,
        end() {
          feed.end();
          mix();
          const flags = { ...first, ...any, sort: first.sort }, file = where.name || "web log", what = nameOf(first, where);
          if (first.local) notes.push("This log is written in the server's own local time and does not say which time zone, so its times can be hours away from UTC.");
          else if (first.sort === "ncsa") notes.push("Each line gives its time zone. The times here are in UTC.");
          else notes.push("The times are in UTC.");
          if (first.guessed) notes.push("The list of fields at the top of the log is missing, so the order IIS usually writes them in was used.");
          if (changes) notes.push(`The list of fields changes ${changes === 1 ? "part way through the log" : count(changes) + " times in the log"}. Each part was read by its own list.`);
          if (any.via) notes.push("The server sits behind another one. Where that passed on the visitor's address, it is used here, but a visitor can send a made-up one.");
          if (!first.says && !any.sent && first.sort !== "httperr") notes.push("The log does not record how much was sent, so a large download cannot be seen in it.");
          const out = work.finish(file, flags, notes);
          if (odd) notes.push(`${plural(odd, "line")} could not be read: cut short, damaged or in another layout.`);
          if (extra && !work.n) notes.push("No line of this log could be read.");
          if (first.sort === "errors") notes.push("An error log has only the requests that went wrong, and not how each was answered.");
          const result = { what, records: work.n, notes, events: out.events, lists: out.lists };
          if (work.from) { result.from = work.from; result.to = work.to; }
          return { result, marks: out.marks, any, layout: first };
        },
      };
    }
    function placed(given) {
      const g = given || {};
      return { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, "") };
    }
    function chosen(bytes, where) {
      const head = bytes.subarray(0, MOST.head);
      return isText(head) ? recognise(new TextDecoder("utf-8").decode(head), where) : null;
    }

    function start(given, each) {
      const where = placed(given);
      let held = [], have = 0, log = null, dead = false, wide = null;
      const encoder = new TextEncoder();
      const pass = (b) => log.push(wide ? encoder.encode(wide.decode(b, { stream: true })) : b);
      function begin() {
        let head = held.length === 1 ? held[0] : new Uint8Array(have);
        if (held.length !== 1) { let at = 0; for (const b of held) { head.set(b, at); at += b.length; } }
        held = [];
        const width = widths(head);
        if (width) wide = new TextDecoder(width);
        const layout = chosen(width ? encoder.encode(new TextDecoder(width).decode(head.subarray(0, MOST.head))) : head, where);
        if (!layout) { dead = true; return; }
        log = reading(where, layout, each);
        pass(head);
      }
      return {
        push(b) {
          if (dead || !b || !b.length) return;
          if (log) { pass(b); return; }
          held.push(have + b.length >= MOST.head ? b : b.slice()); // the piece can be used again by whoever gave it
          have += b.length;
          if (have >= MOST.head) begin();
        },
        end() {
          if (!log && !dead && have) begin();
          if (!log) return null;
          return log.end();
        },
      };
    }
    function open(where) {
      const log = start(where, null);
      return { push: log.push, end() { const got = log.end(); return got && (got.result.records || got.result.notes.length) ? got.result : null; } };
    }
    function read(bytes, where) {
      if (!bytes || !bytes.length) return null;
      const log = open(where);
      log.push(bytes);
      return log.end();
    }

    // ---- one log as a table
    const LABELS = { "cs-username": "Signed in as", "cs(referer)": "Came from", "sc-substatus": "IIS's closer reason", "sc-win32-status": "Windows error number", "s-ip": "Server's address", "s-port": "Server's port", "cs-host": "Site asked for", "cs(host)": "Site asked for", "cs-version": "Version of HTTP", "cs-bytes": "Received",
      "s-computername": "Server's name", "s-sitename": "Site", "c-port": "Visitor's port", "s-siteid": "Site number", "s-queuename": "Site's program group", "s-reason": "Reason", streamid: "Stream", ident: "Name given by the visitor's machine", "also on the line": "Also on the line", "x-forwarded-for": "Passed on for", "cs-method": "Method", "cs-uri": "Page",
      anchormailbox: "Mailbox", urlhost: "Site asked for", authenticateduser: "Signed in as", serverhostname: "Server's name", targetserver: "Sent on to", errorcode: "Error", protocol: "Part of Exchange", backendstatus: "Answer from the server behind", authenticationtype: "Kind of sign-in", genericerrors: "Errors", genericinfo: "Timing and notes" };
    const SHOWN = /^(?:date|time|datetime|c-ip|cs-uri-stem|cs-uri-query|cs\(user-agent\)|sc-status|sc-bytes|time-taken|urlstem|urlquery|useragent|clientipaddress|httpstatus|responsebytes|method)$/;

    function look(bytes, given) {
      if (!bytes || !bytes.length) return null;
      const width = widths(bytes);
      if (width) bytes = new TextEncoder().encode(new TextDecoder(width).decode(bytes));
      const file = placed(given);
      // One entry for each line, in columns of numbers: an object for each of millions of lines would not fit.
      let room = Math.max(1024, Math.min(bytes.length >> 6, 1 << 22)), n = 0;
      const col = { at: Float64Array, line: Uint32Array, t: Float64Array, sent: Float64Array, took: Float64Array, answer: Uint16Array, method: Uint8Array, kind: Uint8Array, ip: Uint32Array, page: Uint32Array, sign: Uint8Array, flags: Uint8Array };
      const types = { ...col };
      for (const k of Object.keys(col)) col[k] = new types[k](room);
      const grow = () => { room *= 2; for (const k of Object.keys(col)) { const next = new types[k](room); next.set(col[k]); col[k] = next; } };
      const names = [""], parts = [], ids = { answer: new Map(), method: new Map() }, listed = { answer: [], method: [] };
      const idOf = (k, v, most) => { let i = ids[k].get(v); if (i === undefined) { if (listed[k].length >= most) return most; i = listed[k].length; v = typeof v === "string" ? own(v) : v; ids[k].set(v, i); listed[k].push(v); } return i; };
      const each = (r, number, at, how, now, layout) => {
        if (how < 0) { parts.push({ row: n, layout }); return; }
        if (n >= room) grow();
        col.at[n] = at; col.line[n] = number;
        if (how) { col.answer[n] = idOf("answer", how === 2 ? "more" : "odd", 65535); col.method[n] = idOf("method", "", 255); col.kind[n] = 255; col.ip[n] = col.page[n] = col.sign[n] = 0; col.t[n] = how === 2 && n ? col.t[n - 1] : 0; col.sent[n] = col.took[n] = 0; col.flags[n] = how === 2 ? 8 : 4; n++; return; }
        col.t[n] = r.t; col.sent[n] = r.sent; col.took[n] = r.took;
        col.answer[n] = idOf("answer", r.level || r.status, 65535);
        col.method[n] = idOf("method", r.method.length <= 20 ? r.method : r.method.slice(0, 20), 255);
        col.kind[n] = now.page.kind;
        col.ip[n] = now.ip.id;
        names[now.ip.id] = now.ip.name;
        col.page[n] = now.page.id;
        col.sign[n] = now.sign;
        col.flags[n] = (now.signIn ? 1 : 0) | (now.gone ? 2 : 0);
        n++;
      };
      const log = start(file, each);
      log.push(bytes);
      const got = log.end();
      if (!got) return null;
      const { result, marks, any } = got, says = got.layout.says;
      parts.unshift({ row: 0, layout: got.layout });

      // Which requests are behind an event. 0 is none.
      const events = result.events, order = new Map(events.map((e, i) => [e, i + 1])), marked = new Uint32Array(n);
      for (let i = 0; i < n; i++) {
        const ip = col.ip[i], page = col.page[i], m = marks.byIp.get(ip), shell = marks.shells.get(page), fresh = marks.fresh.get(page), sign = col.sign[i];
        if (!m && !shell && !fresh) continue;
        const e = (shell && shell.get(ip)) || (m && ((sign && (m.signs.get(sign) || m.refused)) || (m.big && col.sent[i] >= 1e6 && (m.big.get(page) || m.big.get(0))) || (col.flags[i] & 1 && m.login) || (m.scan && col.flags[i] & 2 && m.scan))) || (fresh && fresh.ip === ip && fresh.ev);
        if (e) marked[i] = order.get(e);
      }

      // The choices, counted over the whole log.
      const tally = (from, size) => { const c = new Uint32Array(size); for (let i = 0; i < n; i++) c[from[i]]++; return c; };
      const answers = tally(col.answer, 65536), methods = tally(col.method, 256), kinds = tally(col.kind, 256), hosts = tally(col.ip, names.length), signs = new Map();
      for (let i = 0; i < n; i++) if (marked[i]) { const e = events[marked[i] - 1]; signs.set(e.sign, (signs.get(e.sign) || 0) + 1); }
      const byHost = new Map();
      for (let i = 1; i < names.length; i++) if (hosts[i] && names[i]) byHost.set(names[i], (byHost.get(names[i]) || 0) + hosts[i]);
      const early = [...new Set(events.slice().sort((a, b) => "lmh".indexOf(b.level[0]) - "lmh".indexOf(a.level[0])).map((e) => e.host))].filter((h) => byHost.has(h)).slice(0, 30);
      const top = [...new Set([...early, ...[...byHost].sort((a, b) => b[1] - a[1]).slice(0, 60).map((x) => x[0])])].slice(0, 60).sort((a, b) => byHost.get(b) - byHost.get(a));
      const answerLabel = (key) => (key === "more" ? "More of the line above" : answerWords(key));
      const filters = [
        { id: "answer", label: says ? "Level" : "Answer", options: listed.answer.map((k, i) => ({ value: String(k), label: answerLabel(k), n: answers[i] })).filter((o) => o.n).sort((a, b) => b.n - a.n).slice(0, 200) },
        { id: "method", label: "Method", options: listed.method.map((k, i) => ({ value: k || "-", label: k ? tidy(k, 40) : "None given", n: methods[i] })).filter((o) => o.n).sort((a, b) => b.n - a.n).slice(0, 60) },
        { id: "address", label: "Address", options: top.map((h) => ({ value: h, label: tidy(h, 60), n: byHost.get(h) })) },
        { id: "kind", label: "Kind of page", options: KINDS.map((label, i) => ({ value: String(i), label, n: kinds[i] })).filter((o) => o.n) },
        { id: "marked", label: "Marked", options: !signs.size ? [] : [{ value: "any", label: "Any request worth reading", n: [...signs.values()].reduce((a, b) => a + b, 0) }, ...[...signs].sort((a, b) => b[1] - a[1]).map(([sign, k]) => ({ value: sign, label: events.find((e) => e.sign === sign).what, n: k }))] },
      ].filter((f) => f.options.length && !(says && f.id !== "answer" && f.id !== "address" && f.id !== "marked") && !(f.id === "method" && f.options.length === 1 && f.options[0].value === "-"));
      const columns = [{ id: "t", label: "When", type: "time" }, { id: "host", label: "Address", type: "text" }].concat(says ? [{ id: "answer", label: "Level", type: "text" }, { id: "page", label: "Message", type: "text" }] : [
        { id: "method", label: "Method", type: "text" }, { id: "page", label: "Page", type: "path" }, { id: "answer", label: "Answer", type: "text" }], any.sent ? [{ id: "sent", label: "Sent", type: "size" }] : [], any.took ? [{ id: "took", label: "Took (ms)", type: "number" }] : [], any.ua ? [{ id: "ua", label: "User agent", type: "text" }] : []);

      const utf8 = new TextDecoder("utf-8"), byte = new TextDecoder("latin1"), r = record();
      const layoutAt = (row) => { let k = parts.length - 1; while (k > 0 && parts[k].row > row) k--; return parts[k].layout; };
      function textOf(row) {
        const from = col.at[row], most = Math.min(bytes.length, from + MOST.carry);
        let e = bytes.indexOf(10, from);
        if (e < 0 || e > most) e = most;
        return utf8.decode(bytes.subarray(from, e)).replace(/\r$/, "");
      }
      const readable = (ua) => tidy(maskText(ua.indexOf(" ") < 0 ? ua.replace(/\+/g, " ") : ua.replace(/\\"/g, '"')));
      function rowOf(row) {
        const line = textOf(row), layout = layoutAt(row), more = [], add = (label, value, most) => { const v = tidy(value, most || 4000); if (v && v !== "-") more.push({ label, value: v }); };
        r.said = r.level = ""; r.gone = r.forged = false;
        if (col.flags[row] & 12 || !layout.parse(line, r)) {
          let text = maskText(tidy(line, 4000));
          // With cookies in the log and no telling which part of the line they are, no value is shown.
          if (/cookie|authorization/.test(layout.names)) text = text.replace(/=[^\s&;+,]+/g, "=" + HIDDEN);
          add("Line", count(col.line[row]));
          add("What it says", text);
          return { cells: columns.map((c) => (c.id === "t" ? col.t[row] : c.id === "page" ? cut(text, MOST.cell) : c.id === "answer" ? answerLabel(listed.answer[col.answer[row]]) : c.type === "size" || c.type === "number" ? 0 : "")), more };
        }
        const short = cut(r.query, 4000), url = r.page ? maskUrl(cut(r.page, 4000), short) : "", said = r.said ? maskText(r.said) : "", e = marked[row] ? events[marked[row] - 1] : null;
        const cell = { t: r.t, host: tidy(r.host, 60), method: tidy(r.method, 40), page: tidy(says ? said : url), answer: answerLabel(r.level && !r.status ? r.level : r.status) + (r.level && r.status ? `, ${answerWords(r.level)}` : ""), sent: r.sent, took: r.took, ua: readable(r.ua) };
        if (says) cell.answer = r.level ? answerLabel(r.level) : "";
        if (e) add("Marked", `${e.what}. ${e.detail}`, 1000);
        if (says) add("Message", said); else if (url.length > MOST.cell) add("Whole address", url);
        if (r.query) {
          const list = maskQuery(short).split("&");
          if (/%[0-9a-f]{2}|\+/i.test(short)) for (const part of list.slice(0, 40)) { const eq = part.indexOf("="); add("Sent as " + tidy(plain(eq < 0 ? "?" : part.slice(0, eq), true), 60), maskValue(readUtf8(part.slice(eq + 1)))); }
        }
        if (r.ua.length > MOST.cell) add("Whole user agent", maskText(r.ua));
        const pairs = layout.more(line, r);
        for (const [name, value] of pairs) {
          const low = name.toLowerCase();
          if (SHOWN.test(low) || !value || value === "-" || (!says && (low === "cs-method" || low === "cs-uri")) || (value === "0" && /^sc-/.test(low))) continue;
          const label = LABELS[low] || name.replace(/^cs\((.*)\)$/i, "Header $1");
          // A field that is a secret by its name, such as cs(Cookie), is never shown.
          add(label, (!LABELS[low] && secret(low.replace(/^cs\((.*)\)$/, "$1"))) || low === "backendcookie" ? HIDDEN : /forwarded/.test(low) ? value.replace(/\+/g, " ") : low === "cs-bytes" && +value ? size(+value) : low === "cs(referer)" ? maskAddress(value) : maskValue(value));
        }
        if (r.via) add("Came through", r.via);
        if (r.host) add("Where the address is", INSIDE.test(r.host) ? "Inside the network" : "On the internet");
        add("Line", count(col.line[row]));
        return { cells: columns.map((c) => cell[c.id]), more, ...(e ? { mark: e.kind } : {}) };
      }
      function readUtf8(s) { try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch (x) { return plain(s, true); } }

      // Text looked for in the bytes as they are, a block at a time. IIS writes a space as +, so a space finds both.
      let lastQ = "", lastHits = null;
      const pattern = (q) => new RegExp(byte.decode(new TextEncoder().encode(q)).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/ /g, "[ +]"), "gi");
      function hitsOf(q) {
        if (lastHits && lastQ === q) return lastHits;
        const hits = new Uint8Array(n), re = pattern(q);
        for (let from = 0, row = 0; from < n;) {
          // Whole lines, about four million letters at once.
          let to = from + 1;
          const end = col.at[from] + (1 << 22);
          if (n - from > 1) { let lo = from + 1, hi = n; while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] < end) lo = mid + 1; else hi = mid; } to = lo; }
          const base = col.at[from], stop = to < n ? col.at[to] : bytes.length, text = byte.decode(bytes.subarray(base, Math.min(stop, base + (1 << 23))));
          re.lastIndex = 0;
          row = from;
          for (let m = re.exec(text); m; m = re.exec(text)) {
            const place = base + m.index;
            let lo = row, hi = to;
            while (lo < hi) { const mid = (lo + hi) >> 1; if (col.at[mid] <= place) lo = mid + 1; else hi = mid; }
            row = lo - 1;
            const e = text.indexOf("\n", m.index);
            if (row >= from && (row + 1 >= to || place < col.at[row + 1])) { const own = bytes.indexOf(10, col.at[row]); if (own < 0 || place < own) hits[row] = 1; }
            if (e < 0) break;
            re.lastIndex = e + 1;
            row = Math.max(row, from);
          }
          from = to;
        }
        lastQ = q; lastHits = hits;
        return hits;
      }

      // The rows in the order of a column, worked out once for each. Natively sorted numbers: value first, then place.
      const orders = new Map(), WIDE = 2 ** Math.ceil(Math.log2(n + 1));
      function orderOf(id) {
        if (orders.has(id)) return orders.get(id);
        let value = null;
        const ranks = (list, compare) => { const rank = new Float64Array(list.length); list.map((v, i) => i).sort((a, b) => compare(list[a], list[b])).forEach((i, k) => { rank[i] = k; }); return rank; };
        const text = (a, b) => (String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0);
        if (id === "t") value = (i) => col.t[i];
        else if (id === "sent") value = (i) => col.sent[i];
        else if (id === "took") value = (i) => col.took[i];
        else if (id === "answer") { const rank = ranks(listed.answer, text); value = (i) => rank[col.answer[i]] || 0; }
        else if (id === "method") { const rank = ranks(listed.method, text); value = (i) => rank[col.method[i]] || 0; }
        else if (id === "host") {
          const four = (s) => { const p = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s || ""); return p ? ((+p[1] * 256 + +p[2]) * 256 + +p[3]) * 256 + +p[4] : s ? 2 ** 32 : -1; }, number = names.map(four);
          const rank = new Float64Array(names.length);
          names.map((v, i) => i).sort((a, b) => number[a] - number[b] || text(names[a] || "", names[b] || "")).forEach((i, k) => { rank[i] = k; });
          value = (i) => rank[col.ip[i]];
        } else return null;
        let sorted = true, most = 0;
        for (let i = 0, last = -1; i < n; i++) { const v = value(i); if (v < last) sorted = false; if (v > most) most = v; last = v; }
        const out = new Uint32Array(n);
        if (sorted) for (let i = 0; i < n; i++) out[i] = i;
        else if (most * WIDE < 2 ** 53) {
          const keys = new Float64Array(n);
          for (let i = 0; i < n; i++) keys[i] = Math.floor(value(i)) * WIDE + i;
          keys.sort();
          for (let i = 0; i < n; i++) out[i] = keys[i] % WIDE;
        } else { for (let i = 0; i < n; i++) out[i] = i; out.sort((a, b) => value(a) - value(b) || a - b); }
        orders.set(id, out);
        return out;
      }

      let lastKey = "", lastRows = null, lastNote = "";
      function rowsOf(ask) {
        const picked = {}, q = String(ask.q || "").trim().slice(0, 500), desc = ask.desc !== false;
        for (const f of filters) { const v = ask.filters && ask.filters[f.id]; if (v && v.length) picked[f.id] = [].concat(v).map(String); }
        let sort = columns.some((c) => c.id === ask.sort) ? ask.sort : "t";
        const key = JSON.stringify([q, picked, sort, desc]);
        if (key === lastKey) return lastRows;
        const tests = [], table = (size, on) => { const t = new Uint8Array(size); for (let i = 0; i < size; i++) if (on(i)) t[i] = 1; return t; };
        if (picked.answer) tests.push([col.answer, table(65536, (i) => i < listed.answer.length && picked.answer.includes(String(listed.answer[i])))]);
        if (picked.method) tests.push([col.method, table(256, (i) => i < listed.method.length && picked.method.includes(listed.method[i] || "-"))]);
        if (picked.address) { const set = new Set(picked.address); tests.push([col.ip, table(names.length, (i) => set.has(names[i]))]); }
        if (picked.kind) tests.push([col.kind, table(256, (i) => picked.kind.includes(String(i)))]);
        if (picked.marked) tests.push([marked, table(events.length + 1, (i) => i > 0 && (picked.marked.includes("any") || picked.marked.includes(events[i - 1].sign)))]);
        if (q) tests.push([null, hitsOf(q)]);
        const all = orderOf(sort) || orderOf("t"), out = new Uint32Array(n);
        let k = 0;
        for (let j = 0; j < n; j++) {
          const i = all[j];
          let ok = true;
          for (const [from, on] of tests) if (!on[from ? from[i] : i]) { ok = false; break; }
          if (ok) out[k++] = i;
        }
        let rows = out.slice(0, k);
        lastNote = "";
        if (sort === "page" || sort === "ua") {
          // Text is only on the lines themselves, so it takes reading each of them.
          if (k > MOST.sortText) lastNote = `There are too many requests to put them in order by this column, so they are in order of time. It works with ${count(MOST.sortText)} or fewer: choose a filter first.`;
          else {
            const at = columns.findIndex((c) => c.id === sort), words = new Map();
            for (const i of rows) { const line = textOf(i); r.said = r.level = ""; words.set(i, (col.flags[i] & 12) || !layoutAt(i).parse(line, r) ? line.slice(0, 200) : own(String(columns[at].id === "ua" ? r.ua : says ? r.said : r.page + "?" + r.query).slice(0, 300).toLowerCase())); }
            rows = Uint32Array.from([...rows].sort((a, b) => (words.get(a) < words.get(b) ? -1 : words.get(a) > words.get(b) ? 1 : a - b)));
          }
        }
        if (desc) rows.reverse();
        lastKey = key;
        lastRows = rows;
        return rows;
      }
      function view(given) {
        const ask = given || {}, rows = rowsOf(ask), offset = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.max(1, Math.min(1000, Math.floor(+ask.limit || 200)));
        return { title: result.what, at: "", columns, rows: Array.from(rows.subarray(offset, offset + limit), rowOf), total: rows.length, filters, notes: (lastNote ? [lastNote] : []).concat(result.notes) };
      }
      return { view };
    }
    return { read, open, look };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).weblog = reader;
})(typeof window !== "undefined" ? window : globalThis);
