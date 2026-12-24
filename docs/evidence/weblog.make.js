// Writes made-up web server logs in the real formats, for the demo and the tests. docs/evidence/weblog.js reads them.
// Each returns a Uint8Array: ordinary visits to a small web site, with the requests you give put in among them in
// order of time. The same options always give the same bytes. Every address is from the ranges kept for examples
// (192.0.2.x, 198.51.100.x, 203.0.113.x) or 10.x, and every name is under example.com.
//
//   const make = TRAWL_MAKERS.weblog();
//
//   make.iis({ day: "2026-03-07", folder: "/Portal", quiet: 4000, requests: [            // u_ex260307.log
//     { t: "03:12:31", ip: "203.0.113.66", method: "POST", page: "/Portal/Upload.aspx", referer: "https://portal.example.com/Portal/Upload.aspx" },
//     { t: "03:12:40", ip: "203.0.113.66", page: "/Portal/Uploads/photo_0412.aspx", ua: "python-requests/2.31.0" },
//     { t: "03:14:02", ip: "203.0.113.66", method: "POST", page: "/Portal/Uploads/photo_0412.aspx", ua: "python-requests/2.31.0", times: 14, every: 25 },
//     { t: "03:20:30", ip: "203.0.113.66", page: "/aspnet_client/system_web/4_0_30319/error.aspx", query: "cmd=whoami" }] })
//
//   make.apache({ day: "2026-03-07", zone: "+0100", quiet: 4000, requests: [             // access.log, for Apache or nginx
//     { t: "02:00:00", ip: "198.51.100.23", method: "POST", page: "/wp-login.php", times: 400, every: 2 },
//     { t: "02:14:00", ip: "198.51.100.23", method: "POST", page: "/wp-login.php", status: 302 }] })
//
// A request:
//   t         when, UTC: Unix seconds, or "HH:MM:SS" on `day`
//   ip        the address. method: "GET" when left out. page: the address of the page. query: what follows the ?
//   status    200 when left out. sent: bytes of the answer. received, took (milliseconds): IIS only
//   ua        the visitor's program: a browser when left out, "" for none. referer, user: "" when left out
//   times     how many of them (1), every: seconds between them (1)
// Both take:
//   day       "2026-03-07", or from and to in Unix seconds for a log of several days
//   quiet     about how many ordinary requests (2,000). 0 gives only yours
//   people    how many ordinary visitors (40), and inside: how many of them are staff on 10.x (half)
//   folder    where the site is, "" for the top. site: its name (www.example.com). seed: another number, other visits
// iis also takes:
//   fields    the names for #Fields, in order (IIS 10's usual ones, with sc-bytes and cs-bytes)
//   change    { t, fields }: the list of fields changes at that time
//   server    the server's own address (10.0.0.5)
// apache also takes:
//   layout    "combined", "common" (nobody's program or referer) or "vhost" (the site's name in front)
//   zone      the server's time zone, "+0000"
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).weblog = function maker() {
    const FIELDS = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken".split(" ");
    const AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"];
    const SEARCH = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", PROBE = "Mozilla/5.0 (compatible; PRTG Network Monitor (www.paessler.com); Windows)";
    const WORDS = ["opening hours", "invoice", "contact", "delivery", "price list", "returns", "jobs", "holiday form"];
    const iso = (t) => new Date(t * 1000).toISOString(), two = (n) => String(n).padStart(2, "0");
    const hash = (s) => { let h = 7; for (let i = 0; i < s.length; i++) h = (Math.imul(h, 31) + s.charCodeAt(i)) >>> 0; return h; };

    // The site: pages people walk through, what a browser fetches with them, and the page to sign in.
    function siteOf(o, ending) {
      const at = (p) => (o.folder || "").replace(/\/$/, "") + p, end = "." + ending;
      return ending === "aspx" ? { home: at("/Default.aspx"), top: at("/"), signIn: at("/Login.aspx"), mine: at("/Account.aspx"), search: at("/Search.aspx"), pages: ["/News.aspx", "/Contact.aspx", "/Services.aspx", "/Report.ashx", "/Upload.aspx"].map(at), looks: ["/css/site.css", "/js/site.js", "/images/logo.png", "/images/banner.jpg"].map(at), paper: at("/docs/price-list.pdf") }
        : { home: at("/index" + end), top: at("/"), signIn: at("/wp-login" + end), mine: at("/wp-admin/index" + end), search: at("/search" + end), pages: ["/about" + end, "/contact" + end, "/services" + end, "/news/", "/shop/"].map(at), looks: ["/assets/site.css", "/assets/site.js", "/assets/logo.png", "/assets/banner.jpg"].map(at), paper: at("/docs/price-list.pdf") };
    }

    function requestsOf(given, ending) {
      const o = { quiet: 2000, people: 40, seed: 1, site: "www.example.com", requests: [], ...given };
      const start = o.from || Date.parse((o.day || "2026-03-07") + "T00:00:01Z") / 1000, stop = o.to || start + 86397, midnight = Math.floor(start / 86400) * 86400;
      const s = siteOf(o, ending), all = [], base = "https://" + o.site;
      let state = (hash("weblog" + o.seed) | 1) >>> 0;
      const random = (n) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 4294967296) * n); };
      const sizeOf = (page) => (/\.(?:jpg|pdf)$/.test(page) ? 90000 + hash(page) % 60000 : /\.(?:css|js|png)$/.test(page) ? 6000 + hash(page) % 20000 : 3000 + hash(page) % 9000);
      const put = (t, who, page, more) => { if (t <= stop) all.push({ t, ip: who.ip, method: "GET", page, query: "", status: 200, sent: 0, received: 0, took: 0, ua: who.ua, referer: "", user: "", ...more }); };
      const inside = Math.min(o.people, o.inside === undefined ? o.people >> 1 : o.inside), people = [];
      for (let i = 0; i < o.people; i++) {
        const staff = i < inside, n = i - inside;
        people.push({ ip: staff ? `10.0.${1 + (i >> 7)}.${20 + (i % 128)}` : ["192.0.2.", "198.51.100.", "203.0.113."][n % 3] + (100 + (Math.floor(n / 3) % 150)), ua: AGENTS[random(AGENTS.length)], staff, been: false });
      }
      // Most visits are in the working day.
      const days = Math.max(1, Math.ceil((stop - midnight) / 86400));
      function moment(staff) {
        for (let i = 0; i < 50; i++) {
          const t = midnight + random(days) * 86400 + (staff || random(10) < 7 ? 27000 + random(37800) : random(86400));
          if (t >= start && t <= stop) return t;
        }
        return start + random(Math.max(1, stop - start));
      }
      const quiet = o.people ? o.quiet : 0, probes = Math.min(Math.floor(quiet / 12), Math.floor((stop - start) / 300));
      for (let i = 0; i < probes; i++) put(start + 40 + i * Math.floor((stop - start) / probes), { ip: "10.0.0.9", ua: PROBE }, s.top, { method: "HEAD", sent: 240 });
      for (let i = 0; i < Math.floor(quiet / 100); i++) { const t = moment(false), who = { ip: "192.0.2.10", ua: SEARCH }; put(t, who, "/robots.txt", { status: 404, sent: 1245 }); put(t + 2, who, s.home); put(t + 9, who, s.pages[i % s.pages.length]); }
      // A visit: the first page, what the browser fetches with it, then a few more pages, each from the one before.
      while (all.length < quiet) {
        const who = people[random(people.length)];
        let t = moment(who.staff), from = "", user = "";
        const visit = (page, more) => {
          put(t, who, page, { referer: from, user, ...more });
          from = base + page;
          s.looks.forEach((look, i) => put(t + 1 + (i >> 2), who, look, { referer: from, status: who.been && random(4) ? 304 : 200 }));
          who.been = true;
          t += 4 + random(70);
        };
        const seen = all.length;
        visit(random(3) ? s.home : s.top);
        if (who.staff && random(3)) {
          visit(s.signIn);
          if (!random(9)) { put(t, who, s.signIn, { method: "POST", referer: from, received: 900 }); t += 8 + random(20); }
          put(t, who, s.signIn, { method: "POST", referer: from, status: 302, received: 900, sent: 480 });
          user = "j.example";
          visit(s.mine);
        }
        for (let k = random(5); k > 0; k--) {
          const pick = random(10);
          if (pick === 0) put(t, who, s.paper, { referer: from, user });
          else if (pick === 1) visit(s.search, { query: "q=" + WORDS[random(WORDS.length)].replace(/ /g, "+") });
          else if (pick === 2 && who.staff) { visit(s.search); put(t, who, s.search, { method: "POST", referer: from, user, received: 1400 }); t += 12; }
          else visit(s.pages[random(s.pages.length)]);
        }
        if (all.length === seen) break; // the time left is too short for a visit
      }
      for (const r of all) { if (!r.sent && r.status !== 304) r.sent = sizeOf(r.page) + (r.query ? hash(r.query) % 900 : 0); if (!r.received) r.received = 380 + hash(r.page + r.ip) % 300; r.took = 4 + hash(r.page + r.t) % 90; }
      for (const g of o.requests) {
        const t = typeof g.t === "string" ? midnight + Date.parse("1970-01-01T" + g.t + "Z") / 1000 : g.t;
        for (let i = 0; i < (g.times || 1); i++) {
          const r = { ip: "203.0.113.66", method: "GET", page: "/", query: "", status: 200, ua: AGENTS[0], referer: "", user: "", ...g, t: Math.floor(t + i * (g.every === undefined ? 1 : g.every)) };
          if (r.sent === undefined) r.sent = r.status === 304 ? 0 : r.status >= 400 ? 1245 : 600 + hash(r.page + i) % 900;
          if (r.received === undefined) r.received = (r.method === "POST" ? 900 : 300) + hash(r.ip + i) % 200;
          if (r.took === undefined) r.took = 15 + hash(r.page + r.t) % 200;
          all.push(r);
        }
      }
      return { o, start, all: all.map((r, i) => [r, i]).sort((a, b) => a[0].t - b[0].t || a[1] - b[1]).map((x) => x[0]) };
    }

    function iis(given) {
      const { o, start, all } = requestsOf(given, "aspx"), out = [], server = o.server || "10.0.0.5", dash = (s) => (s === "" || s === undefined ? "-" : String(s).replace(/ /g, "+"));
      let fields = o.fields || FIELDS, change = o.change;
      const head = (t) => out.push("#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", `#Date: ${iso(t).slice(0, 19).replace("T", " ")}`, "#Fields: " + fields.join(" "));
      const value = { date: (r) => iso(r.t).slice(0, 10), time: (r) => iso(r.t).slice(11, 19), "s-ip": () => server, "s-port": () => o.port || 443, "s-sitename": () => "W3SVC1", "s-computername": () => "WEB01", "cs-method": (r) => r.method, "cs-uri-stem": (r) => dash(r.page), "cs-uri-query": (r) => dash(r.query), "cs-username": (r) => dash(r.user), "c-ip": (r) => r.ip,
        "cs-version": () => "HTTP/1.1", "cs(user-agent)": (r) => dash(r.ua), "cs(referer)": (r) => dash(r.referer), "cs-host": () => o.site, "sc-status": (r) => r.status, "sc-substatus": () => 0, "sc-win32-status": (r) => (r.status === 404 ? 2 : r.status === 304 ? 0 : 0), "sc-bytes": (r) => r.sent, "cs-bytes": (r) => r.received, "time-taken": (r) => r.took };
      const line = (r) => fields.map((f) => { const v = value[f.toLowerCase()]; return v ? v(r) : dash(r[f]); }).join(" ");
      head(start);
      for (const r of all) {
        if (change && r.t >= change.t) { fields = change.fields; change = null; head(r.t); }
        out.push(line(r));
      }
      return new TextEncoder().encode(out.join("\r\n") + "\r\n");
    }

    function apache(given) {
      const { o, all } = requestsOf(given, "php"), zone = o.zone || "+0000", shift = (zone[0] === "-" ? -1 : 1) * (+zone.slice(1, 3) * 3600 + +zone.slice(3, 5) * 60), layout = o.layout || "combined";
      const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" "), quoted = (s) => (s ? String(s).replace(/["\\]/g, "\\$&") : "-");
      const line = (r) => {
        const d = new Date((r.t + shift) * 1000), when = `${two(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())} ${zone}`;
        const plain = `${layout === "vhost" ? o.site + ":443 " : ""}${r.ip} - ${r.user || "-"} [${when}] "${r.method} ${quoted(r.page + (r.query ? "?" + r.query : ""))} HTTP/1.1" ${r.status} ${r.sent || "-"}`;
        return layout === "common" ? plain : `${plain} "${quoted(r.referer)}" "${quoted(r.ua)}"`;
      };
      return new TextEncoder().encode(all.map(line).join("\n") + (all.length ? "\n" : ""));
    }
    return { iis, apache };
  };
})(typeof window !== "undefined" ? window : globalThis);
