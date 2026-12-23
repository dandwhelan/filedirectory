// Reads small text files that say who reached a machine, where it connected to and where copies could have gone:
//   AnyDesk (connection_trace.txt, ad.trace, ad_svc.trace), TeamViewer (Connections_incoming.txt, Connections.txt),
//   rclone.conf, setupapi.dev.log, the hosts file, saved Remote Desktop connections (.rdp), OpenSSH's known_hosts and
//   authorized_keys, FileZilla's server lists and WinSCP.ini.
// docs/evidence/README.md has the contract. Several of these files hold passwords and keys. A result is always built
// from named fields that are safe to show, never from a whole line, so a password cannot come out by accident.
// TeamViewer's own log (TeamViewer15_Logfile.log) is left unread: its lines with an address do not say which way the
// session went.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { events: 200000, rows: 200, small: 16 * 1024 ** 2, large: 256 * 1024 ** 2, line: 4000 };
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim(), most || 200);
    const source = (w) => w.name + (w.folder ? ", in " + w.folder : "");

    // ---- text
    function decoded(b) {
      const wide = (from, big) => {
        let part = b.subarray(from, b.length - ((b.length - from) & 1));
        if (big) {
          const swapped = new Uint8Array(part.length);
          for (let i = 0; i + 1 < part.length; i += 2) { swapped[i] = part[i + 1]; swapped[i + 1] = part[i]; }
          part = swapped;
        }
        return new TextDecoder("utf-16le").decode(part);
      };
      if (b[0] === 0xff && b[1] === 0xfe) return wide(2, false);
      if (b[0] === 0xfe && b[1] === 0xff) return wide(2, true);
      const n = Math.min(b.length, 4096) & ~1;
      let even = 0, odd = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      if (n >= 4 && odd > n / 2 * 0.8 && even < n / 2 * 0.1) return wide(0, false);
      if (n >= 4 && even > n / 2 * 0.8 && odd < n / 2 * 0.1) return wide(0, true);
      if (even + odd) return null; // not text
      return new TextDecoder("utf-8").decode(b); // drops its byte order mark
    }

    // Each line with its number. A line too long to be real is cut.
    function* lines(text) {
      for (let at = 0, n = 1; at < text.length; n++) {
        let end = text.indexOf("\n", at);
        if (end < 0) end = text.length;
        const stop = end > at && text[end - 1] === "\r" ? end - 1 : end;
        yield [text.slice(at, Math.min(stop, at + MOST.line)), n];
        at = end + 1;
      }
    }

    // Unix seconds from the parts of a date as written, or 0 when there is no such date.
    function time(y, mo, d, h, mi, s) {
      const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
      return +y >= 1980 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 60 ? t : 0;
    }

    // Puts events in order, and keeps the newest when there are too many.
    function log(out, events) {
      events.sort((a, b) => a.t - b.t);
      if (events.length > MOST.events) {
        out.notes.push(`Only the newest ${count(MOST.events)} events are kept: ${count(events.length - MOST.events)} older ones were left out.`);
        events = events.slice(-MOST.events);
      }
      if (events.length) { out.events = events; out.from = events[0].t; out.to = events[events.length - 1].t; }
      return out;
    }
    function list(out, title, where, from, rows) {
      if (!rows.length) return;
      if (rows.length > MOST.rows) out.notes.push(`Only ${MOST.rows} of the ${count(rows.length)} entries are listed.`);
      (out.lists || (out.lists = [])).push({ title, who: where.user, from, t: where.modified, rows: rows.slice(0, MOST.rows) });
    }

    // ---- what is safe to show
    const HIDDEN = "(not shown: it may hold a password)";
    // One field. In a damaged file two lines can run together and bring a password into the field before it,
    // so a field also ends at the first character that is not text.
    const safe = (v, most) => (/(?:pass|token|secret|key|auth|private|credential|sas|sig)\w*\s*:|=/i.test(v) ? HIDDEN : tidy(v.split(/[\u0000-\u0008\u000a-\u001f\u007f]/, 1)[0], most));
    // A server's name or address, without a sign-in written in front of it (name:password@server).
    function hostOnly(s) {
      const host = s.slice(s.lastIndexOf("@") + 1).replace(/^[a-z][a-z0-9+.-]{0,20}:\/\//i, "").trim();
      return !host || /^(?:[\p{L}\p{N}_.-]{1,253}|\[?[0-9a-f:.]{2,45}(?:%\w{1,20})?\]?)(?::\d{1,5})?$/iu.test(host) ? host : HIDDEN;
    }
    // A web address without a sign-in, what follows a ? or #, or a folder that could be a share's own key.
    function safeUrl(s) {
      const m = /^([a-z][a-z0-9+.-]{0,20}:\/\/)?([^/\\?#]*)([^?#]*)/i.exec(s.trim()), host = hostOnly(m[2]);
      if (/@/.test(m[3]) || !host || host === HIDDEN) return HIDDEN;
      const path = m[3].split("/").map((p) => (!p || (/^[\w .~%-]{1,40}$/.test(p) && !/^(?=.*\d)(?=.*[a-z])[\w-]{15,}$/i.test(p)) ? p : "…")).join("/");
      return tidy((m[1] || "") + host + path);
    }

    // ---- AnyDesk
    const ACCEPTED = { user: "accepted by a person at the machine", password: "let in by the unattended access password", passwd: "let in by the unattended access password" };
    function anydeskSessions(text, where) {
      const events = [], out = { what: "AnyDesk list of sessions", records: 0, notes: [] };
      let odd = 0, outward = 0;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        out.records++;
        const m = /^\s*(Incoming|Outgoing)\s+(\d{4})-(\d\d)-(\d\d),?\s+(\d\d):(\d\d)(?::(\d\d))?\s+(\S+)\s+(\S.*)$/i.exec(line);
        const t = m ? time(m[2], m[3], m[4], m[5], m[6], m[7]) : 0;
        if (!t) { odd++; continue; }
        const went = m[1].toLowerCase() === "outgoing", how = tidy(m[8], 40), rest = m[9].trim().split(/\s+/);
        const number = tidy(rest[rest.length - 1], 60), alias = tidy(rest.slice(0, -1).join(" "), 100), no = /^reject/i.test(how);
        if (went) outward++;
        const other = number + (alias && alias !== number ? ` (${alias})` : "");
        events.push({ t, kind: "remote-session", what: no ? "AnyDesk session turned away" : went ? "AnyDesk session went out" : "AnyDesk session came in", who: where.user,
          detail: `${went ? "To" : "From"} AnyDesk number ${other}, ` + (no ? "rejected" : ACCEPTED[how.toLowerCase()] || `accepted by "${how}"`), from: `${where.name}, line ${n}` });
      }
      if (!events.length && !/anydesk/i.test(where.folder)) return null;
      if (events.length) out.notes.push("AnyDesk writes these times in UTC, to the minute. A wrong password is not recorded here.");
      if (outward) out.notes.push("AnyDesk only lists a session that went out when it was started by an invitation, so others can be missing.");
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // The trace is a large log. Only these messages are kept, each only from the part of AnyDesk that writes it.
    const TRACE = [
      { by: "anynet.any_socket", says: /^Logged in from (\[[0-9a-f:.]+\]|[\w.:-]+):(\d{1,5})(?!\d)/i, make: (m) => ({ what: "AnyDesk connection came in", detail: `From ${m[1]}, port ${m[2]}`, host: m[1].replace(/^\[|\]$/g, "") }) },
      { by: "anynet.any_socket", says: /^Accepting the connect request/i, make: () => ({ what: "AnyDesk accepted a connection request", detail: "Accepted by the program: it does not show that a person agreed" }) },
      { by: "app.prepare_task", says: /^Preparing files in '(.*)'/i, make: (m) => ({ what: "AnyDesk file transfer started", detail: "Files in this folder were made ready to send", path: tidy(m[1], 1000) }) },
      { by: "app.local_file_transfer", says: /^Download started/i, make: () => ({ what: "AnyDesk file transfer started", detail: "A download to this machine" }) },
      { by: "app.ft_src_session", says: /^New session/i, make: () => ({ what: "AnyDesk file transfer started", detail: "Files copied on this machine were offered to the other side" }) },
    ];
    function anydeskTrace(text, where) {
      const events = [], out = { what: "AnyDesk log", records: 0, notes: [] };
      const wanted = / - (?:Logged in from |Accepting the connect request|Preparing files in |Download started|New session)/gi;
      let at = 0, n = 1;
      const upTo = (to) => { for (let i = text.indexOf("\n", at); i >= 0 && i < to; i = text.indexOf("\n", at)) { n++; at = i + 1; } };
      for (let hit = wanted.exec(text); hit; hit = wanted.exec(text)) {
        upTo(hit.index);
        let end = text.indexOf("\n", hit.index);
        if (end < 0) end = text.length;
        wanted.lastIndex = end; // one event for each line at most
        const m = /^\s*\w+\s+(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)?\s(.{0,200}?)\s([a-z_]\w*(?:\.\w+)+) - (.*)$/i.exec(text.slice(at, Math.min(end, at + MOST.line)).replace(/\r$/, ""));
        const t = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        if (!t) continue;
        for (const rule of TRACE) {
          const said = rule.by === m[8].toLowerCase() && rule.says.exec(m[9]);
          if (said) { events.push({ t, kind: "remote-session", who: where.user, ...rule.make(said), from: `${where.name}, line ${n}` }); break; }
        }
        // A log of nothing but these lines is not real, but it must not fill the memory.
        if (events.length >= MOST.events * 2) { events.splice(0, MOST.events); out.dropped = (out.dropped || 0) + MOST.events; }
      }
      upTo(text.length);
      out.records = n - (at >= text.length ? 1 : 0);
      if (out.dropped) out.notes.push(`${count(out.dropped)} of the oldest events were left out.`);
      delete out.dropped;
      out.notes.push(events.length ? "AnyDesk writes the times in this log in UTC." : "The log has no incoming connection and no file transfer.",
        "A rejected session is not looked for here: connection_trace.txt has those. Whether a password was set for unattended access is not read from this log.");
      return log(out, events);
    }

    // ---- TeamViewer
    function teamviewer(text, where, incoming) {
      const events = [], out = { what: incoming ? "TeamViewer list of sessions that came in" : "TeamViewer list of sessions that went out", records: 0, notes: [] };
      let odd = 0;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        out.records++;
        // Found by its dates and cut up by hand: a name can hold spaces, and a pattern for that is slow on a damaged line.
        const d = /(\d\d)-(\d\d)-(\d{4})\s(\d\d):(\d\d):(\d\d)\s(\d\d)-(\d\d)-(\d{4})\s(\d\d):(\d\d):(\d\d)(?!\d)/.exec(line);
        const lead = d && /^\s*(\d{6,12})(?=\s)/.exec(line), t = lead ? time(d[3], d[2], d[1], d[4], d[5], d[6]) : 0;
        if (!t || lead[0].length > d.index) { odd++; continue; }
        // After the dates come the Windows account, the kind of session and a number for the session.
        const id = lead[1], name = tidy(line.slice(lead[0].length, d.index), 100), rest = line.slice(d.index + d[0].length).trim().split(/\s+/);
        if (/^\{?[0-9a-f]{8}-[0-9a-f-]{27}\}?$/i.test(rest[rest.length - 1])) rest.pop();
        const sort = tidy((rest.pop() || "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase(), 40), account = tidy(rest.join(" "), 100);
        const who = where.user || account, stop = time(d[9], d[8], d[7], d[10], d[11], d[12]);
        const until = stop ? `, until ${new Date(stop * 1000).toISOString().slice(0, 19).replace("T", " ")}` : "";
        events.push({ t, kind: "remote-session", what: incoming ? "TeamViewer session came in" : "TeamViewer session went out", who,
          detail: `${incoming ? "From" : "To"} ${name ? `${name} (${id})` : id}${until}${sort ? ", " + sort : ""}${account && account.toLowerCase() !== who.toLowerCase() ? ", Windows account " + account : ""}`, from: `${where.name}, line ${n}` });
      }
      if (!events.length && !/teamviewer/i.test(where.folder)) return null;
      if (events.length) out.notes.push("TeamViewer writes these times in UTC." + (incoming ? " The name is the one the other side chose for itself, so it proves nothing on its own." : ""));
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // ---- files of [sections] with name = value lines
    function sections(text) {
      const all = [];
      let now = null;
      for (const [line, n] of lines(text)) {
        const s = line.trim();
        if (!s || s[0] === "#" || s[0] === ";") continue;
        const head = /^\[(.*)\]$/.exec(s), eq = s.indexOf("=");
        if (head) { now = { name: head[1], line: n, values: new Map() }; all.push(now); }
        else if (now && eq > 0) now.values.set(s.slice(0, eq).trim().toLowerCase(), s.slice(eq + 1).trim());
      }
      return all;
    }

    // ---- rclone
    const RCLONE = [["provider", "provider"], ["user", "user"], ["host", "host"], ["url", "address"], ["endpoint", "endpoint"], ["region", "region"], ["bucket", "bucket"], ["team_drive", "shared drive"], ["drive_id", "drive id"]];
    const NEVER = /pass|token|secret|key|auth|client_id|private|credential|sas/i;
    function rclone(text, where) {
      const out = { what: "rclone settings", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        const s = line.trim();
        if (!s || s[0] === "#" || s[0] === ";") continue;
        if (!s.startsWith("RCLONE_ENCRYPT_V")) break;
        out.notes.push("This rclone settings file is encrypted with a password, so the places it copies to cannot be read.");
        if (where.modified) log(out, [{ t: where.modified, kind: "transfer-setup", what: "rclone was set up", who: where.user, detail: "Its settings are encrypted", from: where.name + ", the file's modified time" }]);
        return out;
      }
      const rows = [], names = [];
      for (const s of sections(text)) {
        const sort = s.values.get("type") || "", type = /^[\w .-]{1,40}$/.test(sort) ? sort : "unknown type", name = safe(s.name, 100), said = [];
        const say = (key, label) => {
          const v = s.values.get(key);
          if (!v || NEVER.test(key)) return;
          said.push(`${label} ${key === "url" || key === "endpoint" ? safeUrl(v) : key === "host" ? hostOnly(v) : safe(v)}`);
        };
        for (const [key, label] of RCLONE) say(key, label);
        if (/^azure/i.test(type)) say("account", "account"); // for other services this is half of a sign-in
        if (type.toLowerCase() === "crypt") {
          const inner = s.values.get("remote") || "";
          // A place can be written out in full, with its passwords, where a name is expected.
          const wraps = !inner ? "another place" : /^:/.test(inner) || /^[^:]*,/.test(inner) || /[="']/.test(inner) ? "a place written out in full, not shown because it may hold a password" : safe(inner);
          said.push("encrypted, kept in " + wraps);
        }
        rows.push({ text: `${name}: ${type}${said.length ? ", " + said.join(", ") : ""}`, note: "Where the copies went" });
        names.push(`${name} (${type})`);
      }
      out.records = rows.length;
      if (!rows.length) out.notes.push("The file names no places to copy to.");
      list(out, "rclone remotes", where, source(where), rows);
      if (rows.length) out.notes.push("The file shows where rclone could copy to, not that anything was copied. Passwords and keys in it are never shown.");
      if (rows.length && where.modified) log(out, [{ t: where.modified, kind: "transfer-setup", what: "rclone was set up", who: where.user, detail: cut("Copies to " + names.join(", "), 400), from: where.name + ", the file's modified time" }]);
      return out;
    }

    // ---- setupapi.dev.log
    function device(id) {
      const parts = id.split(/[\\#]/), at = parts.findIndex((p) => /(?:^|&)Ven_/i.test(p)), vid = parts.findIndex((p) => /^VID_/i.test(p));
      const part = (s, tag) => { const m = new RegExp("(?:^|&)" + tag + "_([^&]*)", "i").exec(s); return m ? tidy(m[1].replace(/_/g, " "), 100) : ""; };
      const i = at >= 0 ? at : vid;
      if (i < 0) return { vendor: "", product: "", serial: "", own: false };
      const instance = parts[i + 1] || "", hex = at < 0;
      return { vendor: part(parts[i], hex ? "VID" : "Ven"), product: part(parts[i], hex ? "PID" : "Prod"), serial: tidy(at >= 0 ? instance.replace(/&\d+$/, "") : instance, 100), own: instance[1] !== "&", hex };
    }
    function setup(text, where) {
      const events = [], seen = new Set(), out = { what: "Windows log of devices being set up", records: 0, notes: [] };
      let id = "", last = null, sectionsSeen = 0;
      for (const [line, n] of lines(text)) {
        if (line[0] === "<") { if (last && /^<<<\s+\[Exit status: FAILURE/i.test(line)) { last.detail += ", but Windows recorded that it failed"; last = null; } continue; }
        if (line[0] !== ">" || !line.startsWith(">>>")) continue;
        const head = /^>>>\s+\[(.*)\]\s*$/.exec(line);
        if (head) {
          sectionsSeen++;
          last = null;
          const m = /^Device Install\b.*? - (.+)$/i.exec(head[1]);
          id = m && /^(?:USBSTOR\\|USB\\VID_|WPDBUSENUMROOT\\|SCSI\\Disk|SWD\\WPDBUSENUM\\)/i.test(m[1]) ? m[1].trim() : "";
          continue;
        }
        const m = id && /^>>>\s+(?:Section start )?(\d{4})\/(\d\d)\/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:$|\s|: Section start)/i.exec(line);
        const t = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        if (!t) continue;
        const d = device(id), known = id.toUpperCase(), drive = /^USBSTOR\\/i.test(id) ? "USB drive" : "Device";
        const name = d.hex ? `Vendor ${d.vendor}, product ${d.product}` : [d.vendor, d.product].filter(Boolean).join(" ") || tidy(id, 200);
        last = { t, kind: "usb", what: `${drive} ${seen.has(known) ? "set up again" : "first set up"}`, detail: name + (d.serial ? `, serial number ${d.serial}${d.own ? "" : " (made up by Windows: it has none of its own)"}` : ""),
          from: `${where.name}, line ${n}`, vendor: d.vendor, product: d.product, serial: d.serial, local: true };
        events.push(last);
        seen.add(known);
        id = "";
      }
      if (!sectionsSeen && !/(?:^|\\)inf$/i.test(where.folder)) return null;
      out.records = sectionsSeen;
      out.notes.push(events.length ? "These times are the machine's own local time and the file does not say which time zone, so they can be hours away from UTC." : "The log has no storage or portable device being set up.");
      if (events.length) out.notes.push("Windows starts a new log when this one is full, so an earlier setup of the same device can be in an older one.");
      return log(out, events);
    }

    // ---- hosts
    function hosts(text, where) {
      const rows = [], away = [], out = { what: "Windows hosts file", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        const parts = line.split("#")[0].trim().split(/\s+/), address = parts.shift();
        if (!/^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:.]*:[0-9a-f:.]*(?:%\w+)?)$/i.test(address)) continue;
        out.records++;
        const own = /^(?:127\.|::1$|0\.0\.0\.0$|::$)/.test(address);
        const names = parts.filter((p) => !(own && /^localhost(?:\.localdomain)?$/i.test(p)));
        if (!names.length) continue;
        const row = { text: tidy(address + " " + names.join(" "), 300), note: "Sends this name somewhere else" };
        // A long list is mostly names that are blocked. The ones sent to a real address come first.
        (own ? rows : away).push(row);
      }
      if (!rows.length && !away.length) out.notes.push("The hosts file has nothing added to it.");
      list(out, "hosts file entries", where, source(where), away.concat(rows));
      return out;
    }

    // ---- saved Remote Desktop connections
    function rdp(text, where) {
      const v = new Map(), KEEP = ["full address", "alternate full address", "username", "gatewayhostname"];
      let settings = 0;
      for (const [line] of lines(text)) {
        const m = /^\s*([^:]{1,60}):([isb]):(.*)$/i.exec(line);
        if (!m) continue;
        settings++;
        const name = m[1].trim().toLowerCase();
        if (KEEP.includes(name) && m[3].trim()) v.set(name, tidy(m[3]));
      }
      if (!settings) return null;
      const out = { what: "Saved Remote Desktop connection", records: settings, notes: [] };
      list(out, "Saved Remote Desktop connection", where, source(where), KEEP.filter((k) => v.has(k)).map((k) => `${k}: ${v.get(k)}`));
      const host = v.get("full address") || v.get("alternate full address") || "";
      if (!host) out.notes.push("This saved connection names no computer.");
      else if (where.modified) log(out, [{ t: where.modified, kind: "rdp-out", what: "Remote Desktop connection saved", who: where.user, detail: `To ${host}${v.get("username") ? " as " + v.get("username") : ""}`, host, from: where.name + ", the file's modified time" }]);
      if (host) out.notes.push("A saved connection does not show that it was used.");
      return out;
    }

    // ---- OpenSSH
    const KEY = /^(?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[a-z0-9@.-]{1,60}$/i;
    function knownHosts(text, where) {
      const found = new Map(), out = { what: "OpenSSH list of servers", records: 0, notes: [] };
      let hashed = 0;
      for (const [line] of lines(text)) {
        const f = line.trim().split(/\s+/), mark = f[0] && f[0][0] === "@" ? f.shift() : "";
        if (!f[0] || f[0][0] === "#" || !KEY.test(f[1] || "")) continue;
        out.records++;
        if (f[0][0] === "|") { hashed++; continue; }
        const name = tidy(f[0], 200) + (mark === "@revoked" ? " (marked as no longer trusted)" : ""), sorts = found.get(name) || new Set();
        sorts.add(f[1]);
        found.delete(name); // a server seen again moves to the newest end
        found.set(name, sorts);
      }
      if (hashed) out.notes.push(`${count(hashed)} ${hashed === 1 ? "entry has its server's name" : "entries have their servers' names"} scrambled, so ${hashed === 1 ? "it is" : "they are"} counted and not listed.`);
      if (!out.records) out.notes.push("The file names no servers.");
      list(out, "SSH servers this account connected to", where, source(where), [...found].reverse().map(([name, sorts]) => `${name}, key type ${[...sorts].join(", ")}`));
      return out;
    }
    // Takes off the options in front of a key. They can hold spaces inside quotes.
    function afterOptions(s) {
      let quoted = false;
      for (let i = 0; i < s.length; i++) {
        if (s[i] === "\\" && quoted) i++;
        else if (s[i] === '"') quoted = !quoted;
        else if (!quoted && /\s/.test(s[i])) return s.slice(i).trim();
      }
      return "";
    }
    function authorized(text, where) {
      const rows = [], out = { what: "OpenSSH list of keys allowed to sign in", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        let s = line.trim();
        if (!s || s[0] === "#") continue;
        if (!KEY.test(s.split(/\s+/, 1)[0])) s = afterOptions(s);
        const f = s.split(/\s+/);
        if (!KEY.test(f[0]) || !f[1]) continue;
        out.records++;
        // A key broken by a space would leave a piece of itself where the comment is, and a damaged line its options.
        const rest = f.slice(2), comment = rest.some((p) => /"/.test(p) || KEY.test(p)) ? HIDDEN : safe(rest.filter((p) => !/^[A-Za-z0-9+/=]{30,}$/.test(p)).join(" "));
        rows.push({ text: `${f[0]}, ${comment ? "comment " + comment : "no comment"}`, note: "Lets its holder sign in without a password" });
      }
      if (!rows.length) out.notes.push("The file lets no key sign in.");
      else if (where.name.toLowerCase() === "administrators_authorized_keys") out.notes.push("These keys can sign in as any administrator of the machine.");
      list(out, "Keys allowed to sign in by SSH", where, source(where), rows.reverse());
      return out;
    }

    // ---- FileZilla and WinSCP
    // The user of a cloud store is half of its sign-in, so a user is only shown for the protocols where it is a name.
    function server(name, host, port, protocol, user, named) {
      return tidy(`${name && name !== host ? safe(name) + ": " : ""}${host}${port ? ", port " + port : ""}, ${protocol}` + (!user ? "" : named ? ", user " + safe(user) : ", its user is not shown"), 400);
    }
    const FILEZILLA = { 0: "FTP", 1: "SFTP", 3: "FTPS", 4: "FTPS", 6: "FTP without encryption", 7: "S3", 9: "WebDAV" };
    function filezilla(text, where) {
      if (!/<FileZilla/i.test(text.slice(0, 2000)) && !/filezilla/i.test(where.folder)) return null;
      const rows = [], recent = where.name.toLowerCase() === "recentservers.xml", out = { what: recent ? "FileZilla recent servers" : "FileZilla saved sites", records: 0, notes: [] };
      const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
      let close = 0;
      for (let at = text.indexOf("<Server>"); at >= 0 && rows.length < 20000;) {
        const next = text.indexOf("<Server>", at + 8);
        if (close >= 0 && close < at) close = text.indexOf("</Server>", at);
        const whole = close >= 0 && (next < 0 || close < next), block = text.slice(at, Math.min(whole ? close : next < 0 ? text.length : next, at + 20000));
        const get = (tag) => { const m = new RegExp(`<${tag}(?: [^<>]{0,100})?>([^<]{0,1000})</${tag}>`).exec(block); return m ? tidy(m[1].replace(/&(amp|lt|gt|quot|apos);/g, (_, e) => ENT[e])) : ""; };
        const host = hostOnly(get("Host")), number = get("Protocol"), port = get("Port");
        if (host) { out.records++; rows.push(server(get("Name"), host, /^\d{1,5}$/.test(port) ? port : "", FILEZILLA[number] || (/^\d{1,3}$/.test(number) ? "protocol number " + number : "protocol not given"), get("User"), /^[013469]$/.test(number))); }
        at = next;
      }
      if (!rows.length) out.notes.push("The file names no servers.");
      else out.notes.push(recent ? "These are servers someone connected to from the quick connect bar." : "A saved site does not show that it was used.");
      list(out, out.what, where, source(where), rows);
      return out;
    }
    const WINSCP = { 0: "SCP", 1: "SFTP", 2: "SFTP", 5: "FTP", 6: "WebDAV", 7: "S3" };
    function winscp(text, where) {
      const rows = [], out = { what: "WinSCP settings", records: 0, notes: [] };
      const plain = (s) => { try { return decodeURIComponent(s); } catch (e) { return s; } };
      const all = sections(text);
      if (!all.length) return null;
      for (const s of all) {
        const m = /^Sessions\\(.*)$/i.exec(s.name), host = m ? hostOnly(plain(s.values.get("hostname") || "")) : "";
        if (!host) continue;
        out.records++;
        const sort = s.values.get("fsprotocol") || "1", port = s.values.get("portnumber") || "", ftps = +(s.values.get("ftps") || 0) > 0;
        // A session made without a name is called user@server.
        rows.push(server(sort === "7" ? "" : tidy(plain(m[1]).replace(/^\uFEFF/, "").replace(/^([^@:/]*):[^@]*@/, "$1@")), host, /^\d{1,5}$/.test(port) ? port : "", sort === "5" && ftps ? "FTPS" : WINSCP[sort] || "protocol not known", plain(s.values.get("username") || ""), /^[01256]$/.test(sort)));
      }
      if (!rows.length) out.notes.push("The file has no saved sites.");
      else out.notes.push("A saved site does not show that it was used. WinSCP leaves out a port that is the usual one for SSH.");
      list(out, "WinSCP saved sites", where, source(where), rows);
      return out;
    }

    // ---- which file it is
    function chosen(name, folder) {
      if (name === "connection_trace.txt") return anydeskSessions;
      if (name === "ad.trace" || name === "ad_svc.trace") return anydeskTrace;
      if (name === "connections_incoming.txt") return (t, w) => teamviewer(t, w, true);
      if (name === "connections.txt") return (t, w) => teamviewer(t, w, false);
      if (name === "rclone.conf" || name === ".rclone.conf") return rclone;
      if (/^setupapi\.dev(?:\.[\w-]+)?\.log$/.test(name)) return setup;
      if (name === "hosts" && /(?:^|\\)drivers\\etc$/.test(folder)) return hosts;
      if (name.endsWith(".rdp")) return rdp;
      if (name === "known_hosts" && /(?:^|\\)\.ssh$/.test(folder)) return knownHosts;
      if (name === "authorized_keys" && /(?:^|\\)\.ssh$/.test(folder)) return authorized;
      if (name === "administrators_authorized_keys" && /(?:^|\\)programdata\\ssh$/.test(folder)) return authorized;
      if (name === "recentservers.xml" || name === "sitemanager.xml") return filezilla;
      if (name === "winscp.ini") return winscp;
      return null;
    }
    function read(bytes, given) {
      const g = given || {}, known = (x) => (typeof x === "number" && x > 0 ? Math.floor(x) : 0);
      const where = { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), user: String(g.user || ""), modified: known(g.modified) };
      const run = chosen(where.name.toLowerCase(), where.folder.toLowerCase());
      if (!run || !bytes || !bytes.length) return null;
      // A log's newest lines are at its end, a settings file's first ones at its start.
      const big = run === anydeskTrace || run === setup, most = big ? MOST.large : MOST.small, over = bytes.length > most;
      const text = decoded(!over ? bytes : big ? bytes.subarray((bytes.length - most) & ~1) : bytes.subarray(0, most));
      if (text === null) return null;
      const out = run(text, where);
      if (!out) return null;
      if (over) out.notes.push(big ? `The file is too large to read whole: only its last ${most / 1024 ** 2} MB were read, and line numbers count from there.` : `The file is far larger than it should be: only its first ${most / 1024 ** 2} MB were read.`);
      if (!out.notes.length) delete out.notes;
      return out;
    }
    return { read };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).text = reader;
})(typeof window !== "undefined" ? window : globalThis);
