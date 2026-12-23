// Windows event logs (.evtx): Security, System, PowerShell, Remote Desktop, Defender and the rest.
//
// A log is a 4,096 byte header ("ElfFile") and then blocks of 65,536 bytes ("ElfChnk"). A block holds
// whole events and everything needed to read them: the names its events use and their templates. An
// event is binary XML, nearly always "use template T with these values", so the reader turns a
// template into a short list of steps once per block and plays it for each event, straight into
// { provider, id, t, channel, computer, sid, data }. No XML text is built.
//
//   TRAWL_READERS.evtx().read(bytes, where)        the result, or null when the bytes are not an event log
//   TRAWL_READERS.evtx().open(where)               { push(bytes), end() } for a log too large to hold whole
//
// Both take a function as a last argument, which is then given every event with all its values. The
// tests use it; without it only the events in TABLE below have their values read, which is much faster.
(function (root) {
  "use strict";
  function reader() {
    const CHUNK = 65536, KEEP = 200000, DEEP = 64, VALUES = 16384;
    // The most steps and bytes of values one event may take, and one block: a damaged event can ask for the
    // same value over and over. An honest event takes under 100,000 and an honest block not much more.
    const WORK = 1000000, BLOCK = 4000000;
    const OPEN = 1, CLOSE = 2, EMPTY = 3, END = 4, TEXT = 5, ATTR = 6, SUB = 7;
    const ENTITY = { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'" };
    const BAD = new Error("This event cannot be read."); // never leaves the reader: the event is counted and left out
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });

    // ---- what to say about an event

    const has = (v) => v !== undefined && v !== null && v !== false && v !== "" && v !== "-";
    const account = (domain, name) => (!has(name) ? "" : has(domain) ? domain + "\\" + name : name);
    const SYSTEM = { "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE" };
    const owner = (sid) => SYSTEM[sid] || sid || "";
    const list = (...parts) => parts.filter(has).join(", ");
    const line = (...parts) => { const s = list(...parts); return s ? s[0].toUpperCase() + s.slice(1) : ""; }; // only for words written here: a name is left as it was
    const flat = (s) => String(s || "").replace(/\s+/g, " ").trim();
    const subject = (d) => account(d.SubjectDomainName, d.SubjectUserName);
    const address = (ip) => (has(ip) ? String(ip).replace(/^::ffff:/i, "") : "");

    // The program at the start of a command line: "C:\Program Files\a\b.exe" -x, or C:\Windows\a.exe -k x.
    function program(command) {
      const c = String(command || "").trim();
      if (c[0] === "\"") { const end = c.indexOf("\"", 1); return end > 0 ? c.slice(1, end) : c.slice(1); }
      const m = /^[^\r\n]*?\.(?:exe|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|msi|scr|pif|dll|sys|cpl)(?=\s|$)/i.exec(c.slice(0, 600));
      return m ? m[0] : c.split(/\s/)[0];
    }
    const started = (command) => { const path = program(command); return { path, command: flat(command) === path ? "" : command }; };

    // The ways of signing in that Windows numbers (event 4624, LogonType).
    const WAYS = { 2: "at the keyboard", 3: "over the network", 4: "to run a scheduled task", 8: "over the network with a plain-text password",
      10: "by Remote Desktop", 11: "at the keyboard with a cached password", 12: "by Remote Desktop with a cached password" };
    // Why a sign-in failed (event 4625, SubStatus or Status).
    const WHY = { "0xc000005e": "no server could check the password", "0xc0000064": "no such account", "0xc000006a": "wrong password",
      "0xc000006d": "wrong name or password", "0xc000006e": "the account is restricted", "0xc000006f": "outside the hours allowed",
      "0xc0000070": "not allowed from that computer", "0xc0000071": "the password has expired", "0xc0000072": "the account is disabled",
      "0xc0000133": "the clocks are too far apart", "0xc000015b": "the account may not sign in this way", "0xc0000192": "the Netlogon service was not running",
      "0xc0000193": "the account has expired", "0xc0000224": "the password must be changed first", "0xc0000234": "the account is locked out",
      "0xc0000413": "stopped by the authentication firewall" };
    const from = (d) => { const ip = address(d.IpAddress); return [ip && "from " + ip, has(d.WorkstationName) && "workstation " + d.WorkstationName]; };

    function signedIn(d) {
      const type = +d.LogonType, name = d.TargetUserName || "";
      if (type === 0 || type === 5 || SYSTEM[d.TargetUserSid] || /\$$/.test(name) || /^(?:DWM|UMFD)-/i.test(name)) return null;
      const what = type === 7 ? "Unlocked the computer" : type === 13 ? "Unlocked the computer with a cached password"
        : type === 9 ? "Signed in with other credentials for the network" : "Signed in " + (WAYS[type] || "(logon type " + d.LogonType + ")");
      return { what, who: account(d.TargetDomainName, name), detail: line(...from(d), d.ElevatedToken === "%%1842" && "with administrator rights") };
    }
    function signInFailed(d) {
      const type = +d.LogonType, why = WHY[String(d.SubStatus).toLowerCase()] || WHY[String(d.Status).toLowerCase()] || (has(d.Status) ? "status " + d.Status : "");
      const what = type === 7 || type === 13 ? "Failed to unlock the computer" : WAYS[type] ? "Failed to sign in " + WAYS[type] : "Failed to sign in";
      return { what, who: account(d.TargetDomainName, d.TargetUserName), detail: line(why, ...from(d)) };
    }
    const signedInAs = (d) => ({ what: "Signed in with other credentials", who: subject(d), path: has(d.ProcessName) ? d.ProcessName : "",
      detail: line("as " + account(d.TargetDomainName, d.TargetUserName), has(d.TargetServerName) && d.TargetServerName !== "localhost" && "to " + d.TargetServerName, address(d.IpAddress) && "from " + address(d.IpAddress)) });
    const accountChange = (what) => (d) => ({ what, who: subject(d), detail: list(account(d.TargetDomainName, d.TargetUserName), d.TargetSid) });
    const addedToGroup = (d) => ({ what: "Added to a group", who: subject(d),
      detail: (has(d.MemberName) ? d.MemberName : d.MemberSid || "An account") + " added to " + (account(d.TargetDomainName, d.TargetUserName) || d.TargetSid || "a group") });
    function programStarted(d) {
      // The account in the event is the one that asked. When the program runs as another, that one is named too.
      const as = has(d.TargetUserName), who = as ? account(d.TargetDomainName, d.TargetUserName) : subject(d);
      return { what: "Program started", who, path: d.NewProcessName || "", command: has(d.CommandLine) ? d.CommandLine : "",
        detail: line(has(d.ParentProcessName) && "started by " + d.ParentProcessName, as && subject(d) && "asked for by " + subject(d), d.TokenElevationType === "%%1937" && "as administrator") };
    }
    // A task is written out as XML; what it runs is in <Command> and <Arguments>.
    function taskAction(xml) {
      const pick = (tag) => { const m = new RegExp("<" + tag + ">([^<]*)</" + tag + ">", "i").exec(xml || ""); return m ? m[1].replace(/&(amp|lt|gt|quot|apos);/g, (_, n) => ENTITY[n]).trim() : ""; };
      const path = pick("Command"), rest = pick("Arguments");
      return { path, command: rest ? path + " " + rest : "" };
    }
    const taskSet = (what) => (d) => ({ what, who: subject(d), detail: d.TaskName || "", ...taskAction(d.TaskContent || d.TaskContentNew) });
    const STARTS = { 0: "starts at boot", 1: "starts with the system", 2: "starts with Windows", 3: "starts when asked", 4: "disabled" };
    const serviceAudited = (d) => ({ what: "Service installed", who: subject(d), ...started(d.ServiceFileName),
      detail: list(d.ServiceName, has(d.ServiceAccount) && "runs as " + d.ServiceAccount, STARTS[d.ServiceStartType]) });
    const shareOpened = (d) => ({ what: "Shared folder opened", who: subject(d), path: String(d.ShareLocalPath || "").replace(/^\\\?\?\\/, ""),
      detail: list(d.ShareName, address(d.IpAddress) && "from " + address(d.IpAddress)) });

    const serviceInstalled = (d, e) => ({ what: "Service installed", who: owner(e.sid), ...started(d.ImagePath),
      detail: list(d.ServiceName, has(d.AccountName) && "runs as " + d.AccountName, d.StartType, d.ServiceType) });
    const logCleared = (d) => ({ what: (has(d.Channel) ? d.Channel : "Event") + " log cleared", who: subject(d), detail: has(d.BackupPath) ? "Saved first to " + d.BackupPath : "" });
    function shutdownAsked(d) {
      return { what: /restart/i.test(d.param5) ? "Restart asked for" : "Shutdown asked for", who: has(d.param7) ? d.param7 : "",
        path: String(d.param1 || "").slice(0, 1000).trim().replace(/ ?\([^()]*\)$/, ""), detail: list(flat(d.param3), flat(d.param6)) };
    }
    const windowsStarted = (d) => ({ what: "Computer started", detail: has(d.MajorVersion) ? "Windows " + [d.MajorVersion, d.MinorVersion, d.BuildVersion].filter(has).join(".") + " started" : "Windows started" });
    const guardStopped = (d) => (/stopped/i.test(d.param2) && /defender|antimalware|windows firewall/i.test(d.param1) ? { what: "Protection service stopped", detail: d.param1 } : null);

    // Remote Desktop sessions. A session at the computer itself has the address LOCAL and is not one of these;
    // a sign-out has no address, so it is only told when the same log showed where the session came from.
    const remote = (d) => (has(d.Address) && !/^local$/i.test(d.Address) ? d.Address : "");
    const session = (what, starts) => (d, e, m) => {
      const where = remote(d);
      if (starts) { if (where) { if (m.sessions.size > 5000) m.sessions.clear(); m.sessions.set(d.SessionID, where); } else m.sessions.delete(d.SessionID); }
      return where ? { what, who: d.User || "", detail: line("from " + where, has(d.SessionID) && "session " + d.SessionID) } : null;
    };
    function sessionOver(d, e, m) {
      const where = m.sessions.get(d.SessionID);
      if (!where) return null;
      m.sessions.delete(d.SessionID);
      return { what: "Remote Desktop session signed out", who: d.User || "", detail: line("from " + where, "session " + d.SessionID) };
    }
    // 1149 is written when the connection is let in, which on some set-ups is before the password is checked.
    const rdpAccepted = (d) => ({ what: "Remote Desktop connection accepted", who: account(d.Param2, d.Param1), detail: has(d.Param3) ? "From " + d.Param3 : "" });
    const rdpOut = (what) => (d, e) => (has(d.Value) ? { what, who: owner(e.sid), detail: "To " + d.Value } : null);

    // PowerShell writes a long script as several events with the same ScriptBlockId. They are joined here.
    const scriptRan = (b, who) => ({ what: "PowerShell script ran", who, path: b.path, command: b.text, detail: flat(b.text.slice(0, 1200)).slice(0, 300) });
    function scriptBlock(d, e, m) {
      const total = +d.MessageTotal || 1, text = String(d.ScriptBlockText || ""), path = has(d.Path) ? d.Path : "";
      if (total <= 1 || !has(d.ScriptBlockId)) return scriptRan({ path, text }, owner(e.sid));
      let b = m.blocks.get(d.ScriptBlockId);
      if (!b) {
        if (m.blocks.size >= 2000) { const first = m.blocks.keys().next().value; m.late.push(m.blocks.get(first).done()); m.blocks.delete(first); }
        b = { t: e.t, who: owner(e.sid), path, parts: [], got: 0, kept: 0, done() { return [this.t, "powershell", scriptRan({ path: this.path, text: this.parts.sort((x, y) => x[0] - y[0]).map((x) => x[1]).join("") }, this.who), 4104]; } };
        m.blocks.set(d.ScriptBlockId, b);
      }
      b.got++;
      if (b.kept < 4000) { b.parts.push([+d.MessageNumber || b.got, text.slice(0, 4000)]); b.kept += text.length; }
      if (b.got < total) return null;
      m.blocks.delete(d.ScriptBlockId);
      return b.done()[2];
    }
    // The older "Windows PowerShell" log: 600 is written as each part of PowerShell starts and 400 when it is
    // ready, all with the command line that started it. One line is kept for each start: the 400, or a 600
    // when the log has no 400 for it.
    function hostStarted(d, e, m) {
      // The third text is lines of name=value: HostName, HostVersion, HostId, HostApplication, EngineVersion...
      const field = {};
      let last = "";
      for (const row of String(d[2] || "").slice(0, 20000).split(/\r?\n/)) {
        const f = /^\s*([A-Za-z]+)=(.*)$/.exec(row);
        if (f) field[last = f[1]] = f[2].trim(); else if (last === "HostApplication" && row.trim()) field[last] += "\n" + row; // a command of several lines
      }
      const command = field.HostApplication || "";
      if (!command) return null;
      const id = field.HostId || command, engine = field.EngineVersion, version = field.HostVersion;
      const made = { what: "PowerShell started", who: owner(e.sid), ...started(command),
        detail: list(field.HostName, version && "version " + version, engine && engine !== version && "engine version " + engine) };
      if (!made.command) made.command = command;
      if (e.id === 400) { m.hosts.delete(id); if (m.ready.size > 20000) m.ready.clear(); m.ready.add(id); return made; }
      if (m.ready.has(id) || m.hosts.has(id)) return null;
      if (m.hosts.size >= 2000) { const first = m.hosts.keys().next().value; m.late.push(m.hosts.get(first)); m.hosts.delete(first); }
      m.hosts.set(id, [e.t, "powershell", made, 600]);
      return null;
    }

    // Defender writes what it found as "file:_C:\a\b.exe; process:_pid:12,ProcessStart:13..."
    const threatFile = (path) => { const all = String(path || "").split(/;\s*/), file = all.find((p) => /^(?:file|containerfile):_/i.test(p)); return (file || all[0]).replace(/^[a-z]+:_/i, ""); };
    const threat = (what) => (d) => ({ what, who: has(d["Detection User"]) ? d["Detection User"] : "", path: threatFile(d.Path),
      detail: list(d["Threat Name"], d["Severity Name"], d["Category Name"], has(d["Action Name"]) && "action: " + d["Action Name"]) });
    const EXCLUDED = { paths: "folder or file", extensions: "file ending", processes: "program", ipaddresses: "address" };
    function exclusion(d) {
      // "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Tools = 0x0" as the new value, or as the old one when it is taken away
      const cut = (v) => { const text = String(v || "").slice(0, 2000).trim().replace(/ ?= ?0x[0-9a-f]+$/i, ""), at = text.toLowerCase().indexOf("\\exclusions\\"), rest = at < 0 ? "" : text.slice(at + 12), to = rest.indexOf("\\"); return to > 0 ? [rest.slice(0, to), rest.slice(to + 1)] : null; };
      const now = cut(d["New Value"]), found = now || cut(d["Old Value"]);
      if (!found) return null;
      return { what: now ? "Defender exclusion added" : "Defender exclusion removed", path: found[1], detail: line(EXCLUDED[found[0].toLowerCase()] || found[0]) };
    }
    const say = (what, detail) => () => ({ what, detail: detail || "" });

    const sysmonStart = (d) => ({ what: "Program started", who: d.User || "", path: d.Image || "", command: has(d.CommandLine) ? d.CommandLine : "", detail: line(has(d.ParentImage) && "started by " + d.ParentImage) });
    // Initiated says which end began it: this computer, or the other one.
    const place = (ip, port) => address(ip) + (has(port) ? ":" + port : "");
    const sysmonNet = (d) => ({ what: d.Initiated === "false" ? "Network connection accepted" : "Network connection made", who: d.User || "", path: d.Image || "",
      detail: line((d.Initiated === "false" ? "from " + place(d.SourceIp, d.SourcePort) + " to " : "to ") + place(d.DestinationIp, d.DestinationPort), d.DestinationHostname, d.Protocol) });
    const sysmonFile = (d) => ({ what: "File created", who: d.User || "", path: d.TargetFilename || "", detail: has(d.Image) ? "By " + d.Image : "" });
    const sysmonDns = (d) => ({ what: "Name looked up", who: d.User || "", path: d.Image || "", detail: list(d.QueryName, has(d.QueryResults) && "answer: " + String(d.QueryResults).slice(0, 1000).replace(/;$/, "")) });

    // One row for each event worth a line on the time line: the log it is in (its channel), its number, the
    // provider when the number alone is not enough ("" for any), the kind, and a function that is given the
    // event's named values and the event, and says what happened or returns null to leave it out. To add an
    // event, add a row.
    const LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", DEFENDER = "Microsoft-Windows-Windows Defender/Operational";
    const SYSMON = "Microsoft-Windows-Sysmon/Operational", SCM = "Service Control Manager", KERNEL = "Microsoft-Windows-Kernel-General";
    const TABLE = [
      ["Security", 4624, "", "logon", signedIn],
      ["Security", 4625, "", "logon-failed", signInFailed],
      ["Security", 4648, "", "logon-as", signedInAs],
      ["Security", 4720, "", "account", accountChange("Account created")],
      ["Security", 4722, "", "account", accountChange("Account enabled")],
      ["Security", 4724, "", "account", accountChange("Account password reset")],
      ["Security", 4726, "", "account", accountChange("Account deleted")],
      ["Security", [4728, 4732, 4756], "", "group", addedToGroup],
      ["Security", 1102, "", "log-cleared", (d) => ({ what: "Security log cleared", who: subject(d) })],
      ["Security", 4688, "", "process", programStarted],
      ["Security", 4698, "", "task", taskSet("Scheduled task created")],
      ["Security", 4702, "", "task", taskSet("Scheduled task changed")],
      ["Security", 4697, "", "service-installed", serviceAudited],
      ["Security", 5140, "", "share", shareOpened],
      ["System", 7045, SCM, "service-installed", serviceInstalled],
      ["System", 104, "Microsoft-Windows-Eventlog", "log-cleared", logCleared],
      ["System", 6005, "EventLog", "power", say("Computer started", "The event log service started")],
      ["System", 6006, "EventLog", "power", say("Computer shut down", "The event log service stopped")],
      ["System", 1074, "User32", "power", shutdownAsked],
      ["System", 12, KERNEL, "power", windowsStarted],
      ["System", 13, KERNEL, "power", say("Computer shut down", "Windows shut down")],
      ["System", 7036, SCM, "service-stopped", guardStopped],
      [LSM, 21, "", "rdp-in", session("Remote Desktop session started", true)],
      [LSM, 22, "", "rdp-in", session("Remote Desktop session ready", true)],
      [LSM, 23, "", "rdp-in", sessionOver],
      [LSM, 24, "", "rdp-in", session("Remote Desktop session disconnected", false)],
      [LSM, 25, "", "rdp-in", session("Remote Desktop session reconnected", true)],
      ["Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", 1149, "", "rdp-in", rdpAccepted],
      ["Microsoft-Windows-TerminalServices-RDPClient/Operational", 1024, "", "rdp-out", rdpOut("Remote Desktop connection to another computer started")],
      ["Microsoft-Windows-TerminalServices-RDPClient/Operational", 1102, "", "rdp-out", rdpOut("Remote Desktop connected to another computer")],
      ["Microsoft-Windows-PowerShell/Operational", 4104, "", "powershell", scriptBlock],
      ["PowerShellCore/Operational", 4104, "", "powershell", scriptBlock],
      ["Windows PowerShell", [400, 600], "", "powershell", hostStarted],
      [DEFENDER, 1116, "", "defender-found", threat("Defender found a threat")],
      [DEFENDER, 1117, "", "defender-found", threat("Defender acted on a threat")],
      [DEFENDER, 5001, "", "defender-off", say("Defender real-time protection turned off")],
      [DEFENDER, 5010, "", "defender-off", say("Defender spyware scanning turned off")],
      [DEFENDER, 5012, "", "defender-off", say("Defender virus scanning turned off")],
      [DEFENDER, 5007, "", "defender-exclusion", exclusion],
      ["Microsoft-Windows-TaskScheduler/Operational", 106, "", "task", (d) => ({ what: "Scheduled task registered", who: has(d.UserContext) ? d.UserContext : "", detail: d.TaskName || "" })],
      ["Microsoft-Windows-TaskScheduler/Operational", 200, "", "task-ran", (d) => ({ what: "Scheduled task started a program", path: d.ActionName || "", detail: d.TaskName || "" })],
      ["Microsoft-Windows-Bits-Client/Operational", 59, "", "download", (d, e) => (has(d.url) ? { what: "Background download started", who: owner(e.sid), detail: d.url } : null)],
      [SYSMON, 1, "", "process", sysmonStart],
      [SYSMON, 3, "", "connection", sysmonNet],
      [SYSMON, 11, "", "file-made", sysmonFile],
      [SYSMON, 22, "", "dns", sysmonDns],
    ];
    const BY_CHANNEL = new Map();
    for (const [channel, ids, provider, kind, make] of TABLE) {
      const key = channel.toLowerCase(), rows = BY_CHANNEL.get(key) || BY_CHANNEL.set(key, new Map()).get(key);
      for (const id of [].concat(ids)) (rows.get(id) || rows.set(id, []).get(id)).push({ provider: provider.toLowerCase(), kind, make });
    }
    // Plain names for the logs people ask about. Any other is its channel and "event log".
    const LOGS = { security: "Security event log", system: "System event log", application: "Application event log", setup: "Setup event log",
      "windows powershell": "Windows PowerShell event log", "microsoft-windows-powershell/operational": "PowerShell script event log",
      "microsoft-windows-terminalservices-localsessionmanager/operational": "Remote Desktop sessions event log",
      "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "Remote Desktop connections event log",
      "microsoft-windows-terminalservices-rdpclient/operational": "Remote Desktop client event log",
      "microsoft-windows-windows defender/operational": "Windows Defender event log", "microsoft-windows-taskscheduler/operational": "Task Scheduler event log",
      "microsoft-windows-bits-client/operational": "Background downloads (BITS) event log", "microsoft-windows-sysmon/operational": "Sysmon event log" };
    const logName = (channel) => (channel ? LOGS[channel.toLowerCase()] || channel + " event log" : "Windows event log");
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");

    // ---- reading

    function open(where, each) {
      const fileName = (where && where.name) || "the event log";
      const carry = new Uint8Array(CHUNK), codes = new Uint16Array(32);
      const names = new Map(), templates = new Map();              // of the block being read, by where they are in it
      const vAt = new Int32Array(VALUES), vLen = new Int32Array(VALUES), vType = new Uint8Array(VALUES); // the values an event gives its template
      const el = new Array(DEEP + 1), as = new Array(DEEP + 1), body = new Array(DEEP + 1), many = new Array(DEEP + 1), kids = new Uint8Array(DEEP + 1);
      const ids = new Map(), channels = new Map(), origins = new Map(), events = [];
      const memory = { sessions: new Map(), blocks: new Map(), hosts: new Map(), ready: new Set(), late: [] }; // what one event needs to know of another
      let b = carry, size = 0;                                       // the block being read and how much of it there is
      let stage = 0, need = 44, have = 0, headSize = 4096;           // 0 the header, 1 the blocks, 2 not an event log
      let records = 0, oldest = 0, newest = 0, damaged = 0, unread = 0, cut = false, dropped = 0;
      let spent = 0, compiled = 0;                                   // the work done on the block being read, and the bytes of templates read
      let lastChannel = null, lastRows = null;
      // The event being read.
      let rProvider, rChannel, rComputer, rSid, rId, rLevel, rT, rFrac, pairs, depth, part, attr, attrText, attrGone, stop, work;

      const u16 = (o) => b[o] | b[o + 1] << 8;
      const u32 = (o) => (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0;
      const magic = (o, word) => { for (let i = 0; i < 8; i++) if (b[o + i] !== (i < 7 ? word.charCodeAt(i) : 0)) return false; return true; };

      // UTF-16 text, up to the first zero.
      function wide(at, len) {
        const end = at + (len & ~1);
        if (len <= 0) return "";
        if (at < 0 || end > size) throw BAD;
        if (len <= 64) {
          let n = 0;
          for (let i = at; i < end; i += 2) { const c = b[i] | b[i + 1] << 8; if (!c) break; codes[n++] = c; }
          return n === 32 ? String.fromCharCode.apply(null, codes) : String.fromCharCode.apply(null, codes.subarray(0, n));
        }
        let stopAt = at;
        while (stopAt < end && (b[stopAt] || b[stopAt + 1])) stopAt += 2;
        return utf16.decode(b.subarray(at, stopAt));
      }
      function ansi(at, len) {
        if (at < 0 || at + len > size) throw BAD;
        let s = "";
        for (let i = at; i < at + len && b[i]; i++) s += String.fromCharCode(b[i]);
        return s;
      }
      const two = (n) => (n < 10 ? "0" : "") + n;
      const hexOf = (at, len) => { let s = ""; for (let i = at; i < at + len; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16); return s; };
      function big(at, signed) {
        const lo = u32(at), hi = u32(at + 4);
        if (hi < 0x200000 && !(signed && hi & 0x80000000)) return String(hi * 4294967296 + lo);
        const v = (BigInt(hi) << 32n) | BigInt(lo);
        return String(signed ? BigInt.asIntN(64, v) : v);
      }
      // A Windows time is 100 nanosecond steps since 1601. Seconds since 1970, and what is left over.
      function seconds(at) {
        const lo = u32(at), hi = u32(at + 4), rest = hi * 4967296 + lo; // 2^32 is 429 * 10^7 + 4,967,296
        return [hi * 429 + Math.floor(rest / 1e7) - 11644473600, rest % 1e7];
      }
      function stamp(at) {
        const [t, frac] = seconds(at);
        if (t > 0 && t < 4102444800) { rT = t; rFrac = frac; }
      }
      function when(at) {
        const [t, frac] = seconds(at), d = new Date(t * 1000);
        if (isNaN(d)) return "";
        return d.toISOString().slice(0, 19) + "." + String(frac).padStart(7, "0") + "Z";
      }
      function sid(at, len) {
        const n = b[at + 1];
        if (len < 8 || len < 8 + n * 4) return "";
        let s = "S-" + b[at] + "-" + (b[at + 2] * 1099511627776 + b[at + 3] * 4294967296 + (b[at + 4] << 24 >>> 0) + (b[at + 5] << 16 | b[at + 6] << 8 | b[at + 7]));
        for (let i = 0; i < n; i++) s += "-" + u32(at + 8 + i * 4);
        return s;
      }
      const guid = (at) => "{" + hexOf(at + 3, 1) + hexOf(at + 2, 1) + hexOf(at + 1, 1) + hexOf(at, 1) + "-" + hexOf(at + 5, 1) + hexOf(at + 4, 1) + "-" + hexOf(at + 7, 1) + hexOf(at + 6, 1) + "-" + hexOf(at + 8, 2) + "-" + hexOf(at + 10, 6) + "}";
      // A float as Windows writes it, which is C's %.7g or %.15g with three digits of exponent: 0.1, 1.234568e+008.
      function float(at, len) {
        const view = new DataView(b.buffer, b.byteOffset + at, len), v = len === 4 ? view.getFloat32(0, true) : view.getFloat64(0, true), digits = len === 4 ? 7 : 15;
        if (!isFinite(v) || !v) return String(v);
        const [shown, power] = v.toExponential(digits - 1).split("e");
        if (+power >= -4 && +power < digits) return String(+v.toPrecision(digits));
        return shown.replace(/\.?0+$/, "") + "e" + (+power < 0 ? "-" : "+") + String(Math.abs(+power)).padStart(3, "0");
      }

      // One value as Windows would write it in the event's XML.
      function text(type, at, len) {
        if (at < 0 || len < 0 || at + len > size || (work += len) > WORK) throw BAD;
        switch (type) {
          case 0x01: case 0x23: return wide(at, len);
          case 0x02: return ansi(at, len);
          case 0x03: return len < 1 ? "" : String(b[at] << 24 >> 24);
          case 0x04: return len < 1 ? "" : String(b[at]);
          case 0x05: return len < 2 ? "" : String(u16(at) << 16 >> 16);
          case 0x06: return len < 2 ? "" : String(u16(at));
          case 0x07: return len < 4 ? "" : String(u32(at) | 0);
          case 0x08: return len < 4 ? "" : String(u32(at));
          case 0x09: return len < 8 ? "" : big(at, true);
          case 0x0a: return len < 8 ? "" : big(at, false);
          case 0x0b: return len < 4 ? "" : float(at, 4);
          case 0x0c: return len < 8 ? "" : float(at, 8);
          case 0x0d: return len < 1 ? "" : (len >= 4 ? u32(at) : b[at]) ? "true" : "false";
          case 0x0e: return hexOf(at, len).toUpperCase();
          case 0x0f: return len < 16 ? "" : guid(at);
          case 0x10: case 0x14: case 0x15: return len >= 8 ? "0x" + (u32(at + 4) ? u32(at + 4).toString(16) + u32(at).toString(16).padStart(8, "0") : u32(at).toString(16)) : len >= 4 ? "0x" + u32(at).toString(16) : "";
          case 0x11: return len < 8 ? "" : when(at);
          case 0x12: return len < 16 ? "" : u16(at) + "-" + two(u16(at + 2)) + "-" + two(u16(at + 6)) + "T" + two(u16(at + 8)) + ":" + two(u16(at + 10)) + ":" + two(u16(at + 12)) + "." + String(u16(at + 14)).padStart(3, "0") + "0000Z";
          case 0x13: return sid(at, len);
          case 0x00: return "";
          default: return hexOf(at, Math.min(len, 4096)).toUpperCase();
        }
      }
      // A value that is several: text is one after another with a zero between, the rest are all one size.
      const WIDTH = { 3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8 };
      function several(type, at, len) {
        const out = [];
        if (at < 0 || len < 0 || at + len > size || (work += len) > WORK) throw BAD;
        if (type === 1) {
          for (let p = at, from = at; p + 1 < at + len && out.length < 4096; p += 2) if (!(b[p] | b[p + 1])) { out.push(wide(from, p - from)); from = p + 2; } else if (p + 2 >= at + len) out.push(wide(from, p + 2 - from));
        } else if (type === 2) {
          for (let p = at, from = at; p < at + len && out.length < 4096; p++) if (!b[p]) { out.push(ansi(from, p - from)); from = p + 1; } else if (p + 1 === at + len) out.push(ansi(from, p + 1 - from));
        } else if (type === 0x13) {
          for (let p = at; p + 8 <= at + len && out.length < 4096; p += 8 + b[p + 1] * 4) out.push(sid(p, at + len - p));
        } else {
          const w = type === 0x10 ? (len % 8 ? 4 : 8) : WIDTH[type];
          if (!w) return [text(type, at, len)];
          for (let p = at; p + w <= at + len && out.length < 4096; p += w) out.push(text(type, p, w));
        }
        return out;
      }
      const whole = (type, at, len) => (len === 1 ? b[at] : len === 2 ? u16(at) : len === 4 ? u32(at) : len === 8 ? u32(at + 4) * 4294967296 + u32(at) : parseInt(text(type, at, len), 10));

      // A name from the block's table of names: where the next with the same hash is, the hash, the length, the text.
      function name(at) {
        let s = names.get(at);
        if (s !== undefined) return s;
        if (at < 512 || at + 8 > size) throw BAD;
        s = wide(at + 8, u16(at + 6) * 2);
        names.set(at, s);
        return s;
      }
      const pastName = (p) => p + 10 + u16(p + 6) * 2; // a name is written out where it is first used
      // Does an element's length, and its name after it, make sense at q?
      const fits = (q, end) => { const at = u32(q + 4); return q + 4 + u32(q) <= end && at >= 512 && at + 8 <= size; };

      // Binary XML from p to the token that ends it, as a list of steps [what, a, b] for run() to play.
      function compile(p, end, ops) {
        let open = 0;
        while (p < end) {
          const token = b[p];
          if (token & 0xb0) throw BAD;
          switch (token & 0x0f) {
            case 0x00: return p + 1;
            case 0x01: {
              // In a template an element starts with the number of the value it depends on, then its length.
              // Outside one the number is not there, and then the length read after it makes no sense.
              let q = p + 3, dep = u16(p + 1);
              if (!fits(q, end)) { q = p + 1; dep = 0xffff; if (!fits(q, end)) throw BAD; }
              const at = u32(q + 4);
              q += 8;
              if (at === q) q = pastName(q);
              ops.push(OPEN, name(at), dep === 0xffff ? -1 : dep);
              p = token & 0x40 ? q + 4 : q; // then how long its attributes are, which the tokens say too
              if (++open > DEEP) throw BAD;
              break;
            }
            case 0x02: ops.push(CLOSE, 0, 0); p++; break;
            case 0x03: ops.push(EMPTY, 0, 0); p++; open--; break;
            case 0x04: ops.push(END, 0, 0); p++; open--; break;
            case 0x05: {
              const n = u16(p + 2) * 2;
              if (b[p + 1] !== 1 || p + 4 + n > end) throw BAD;
              ops.push(TEXT, wide(p + 4, n), 0);
              p += 4 + n;
              break;
            }
            case 0x06: case 0x09: case 0x0a: {
              const at = u32(p + 1), kind = token & 0x0f;
              p += 5;
              if (at === p) p = pastName(p);
              if (kind === 0x06) ops.push(ATTR, name(at), 0);
              else if (kind === 0x09) { const n = name(at); ops.push(TEXT, ENTITY[n] || "&" + n + ";", 0); } // &amp; and the like
              break;                                                                                       // 0x0a is a processing instruction: nothing to keep
            }
            case 0x07: {
              const n = u16(p + 1) * 2;
              if (p + 3 + n > end) throw BAD;
              ops.push(TEXT, wide(p + 3, n), 0);
              p += 3 + n;
              break;
            }
            case 0x08: ops.push(TEXT, String.fromCharCode(u16(p + 1)), 0); p += 3; break;
            case 0x0b: p += 3 + u16(p + 1) * 2; break;
            case 0x0d: case 0x0e: ops.push(SUB, u16(p + 1), (token & 0x0f) === 0x0e ? 1 : 0); p += 4; break;
            case 0x0f: p += 4; break;
            default: throw BAD; // a template inside a template is not something Windows writes
          }
          if (ops.length > 300000) throw BAD;
        }
        return p;
      }

      // A template: where the next with the same hash is, its id (16 bytes), its length, then binary XML.
      function template(at) {
        let ops = templates.get(at);
        if (ops) return ops;
        if (ops === null) throw BAD;
        templates.set(at, null); // until it has been read, so that a damaged one is not tried again for every event
        if (at < 512 || at + 24 > size) throw BAD;
        const end = at + 24 + u32(at + 20);
        if (end > size || (compiled += end - at) > CHUNK * 4) throw BAD; // a block's templates are in the block, so they are no longer than it
        ops = [];
        compile(at + 24, end, ops);
        templates.set(at, ops);
        return ops;
      }

      // One piece of binary XML: an event, or a value of an event that is XML itself.
      function fragment(p, end, base, level) {
        if (level > 16 || end > size || (work += 64) > WORK) throw BAD;
        while (p + 4 <= end && b[p] === 0x0f) p += 4;
        if (p >= end) return;
        if (b[p] === 0x0c) {
          if (p + 14 > end) throw BAD;
          const at = u32(p + 6);
          p += 10;
          const ops = template(at);
          if (at === p) p += 24 + u32(p + 20); // the template is written out here, the first time the block uses it
          if (p + 4 > end) throw BAD;
          const n = u32(p);
          let q = p + 4 + n * 4;
          if (n > 4096 || base + n > VALUES || q > end) throw BAD;
          for (let i = 0, d = p + 4; i < n; i++, d += 4) {
            const len = u16(d);
            vAt[base + i] = q; vLen[base + i] = len; vType[base + i] = b[d + 2];
            q += len;
          }
          if (q > end) throw BAD;
          run(ops, base, n, level);
        } else if ((b[p] & 0xbf) === 0x01) {
          const ops = [];
          work += end - p;
          compile(p, end, ops);
          run(ops, base, 0, level);
        } else throw BAD;
      }

      // Is this event one the table has a row for? Asked once its System part has been read.
      function rows(channel, id) {
        if (channel !== lastChannel) { lastChannel = channel; lastRows = BY_CHANNEL.get(channel.toLowerCase()) || null; }
        return lastRows === null ? undefined : lastRows.get(id);
      }
      function wanted() {
        if (pairs !== null) return true;
        if (each || rows(rChannel, rId)) { pairs = []; return true; }
        stop = true;
        return false;
      }
      // The few values of the System part that the reader keeps. s is text from the template, or null for a value.
      function system(s, type, at, len) {
        if (depth !== 3) return;
        const e = el[3];
        if (attr === null) {
          if (e === "EventID") rId = s === null ? whole(type, at, len) : parseInt(s, 10);
          else if (e === "Channel") rChannel = s === null ? text(type, at, len) : s;
          else if (e === "Computer") rComputer = s === null ? text(type, at, len) : s;
          else if (e === "Level") rLevel = s === null ? whole(type, at, len) : parseInt(s, 10);
        } else if (attr === "SystemTime") {
          if (e !== "TimeCreated") return;
          if (s === null && type === 0x11 && len >= 8) stamp(at);
          else { const t = Date.parse(s === null ? text(type, at, len) : s); if (t > 0 && t < 4102444800000) { rT = Math.floor(t / 1000); rFrac = (t % 1000) * 10000; } }
        } else if (attr === "Name") { if (e === "Provider") rProvider = s === null ? text(type, at, len) : s; }
        else if (attr === "UserID") { if (e === "Security") rSid = s === null ? text(type, at, len) : s; }
      }
      function attrEnd() {
        if (attr === null) return;
        if (pairs !== null && part > 1 && depth > 2 && !attrGone) {
          if (attr === "Name" && el[depth] === "Data") as[depth] = attrText;
          else if (attr !== "xmlns" && !attr.startsWith("xmlns:")) pairs.push(attr, attrText);
        }
        attr = null;
      }
      // An element has ended. One with no elements inside it is a value: <Data Name="x">, or <x> in UserData.
      function close() {
        if (depth <= 0) return;
        if (pairs !== null && part > 1 && depth > 2 && !kids[depth]) {
          const nm = as[depth] !== null ? as[depth] : el[depth] === "Data" ? null : el[depth], list = many[depth];
          if (list !== null && list.length) for (let i = 0; i < list.length; i++) pairs.push(nm, list[i]); // Windows writes the element once for each
          else if (part === 2 || depth > 3 || body[depth] !== "") pairs.push(nm, body[depth]);
        }
        if (depth === 2) part = 0;
        depth--;
      }
      // Where the element that starts at step i ends.
      function past(ops, i) {
        let open = 0;
        for (; i < ops.length; i += 3) {
          const what = ops[i];
          if (what === OPEN) open++;
          else if ((what === END || what === EMPTY) && --open === 0) return i;
        }
        return i;
      }

      // Plays a template's steps for one event: base is where its n values are in vAt, vLen and vType.
      function run(ops, base, n, level) {
        if ((work += ops.length) > WORK) throw BAD;
        for (let i = 0; i < ops.length && !stop; i += 3) {
          switch (ops[i]) {
            case OPEN: {
              const dep = ops[i + 2], nm = ops[i + 1];
              if (dep >= 0 && dep < n && vType[base + dep] === 0 && depth > 0) { i = past(ops, i); break; } // Windows leaves out an element whose value is not there
              if (depth === 1) {
                part = nm === "System" ? 1 : nm === "EventData" ? 2 : nm === "UserData" ? 3 : 4;
                if (part !== 1 && !wanted()) return;
              }
              if (++depth > DEEP) throw BAD;
              kids[depth - 1] = 1;
              el[depth] = nm; as[depth] = null; body[depth] = ""; many[depth] = null; kids[depth] = 0;
              attr = null;
              break;
            }
            case ATTR: attrEnd(); attr = ops[i + 1]; attrText = ""; attrGone = false; break;
            case CLOSE: attrEnd(); break;
            case EMPTY: attrEnd(); close(); break;
            case END: close(); break;
            case TEXT:
              if (part === 1) system(ops[i + 1], 0, 0, 0);
              else if (pairs !== null && depth > 0) { if (attr !== null) attrText += ops[i + 1]; else body[depth] += ops[i + 1]; }
              break;
            case SUB: {
              const k = ops[i + 1];
              if (k >= n) break;
              const type = vType[base + k], at = vAt[base + k], len = vLen[base + k];
              if (type === 0) { if (ops[i + 2]) { if (attr !== null) attrGone = true; else kids[depth] = 1; } } // not there: Windows leaves out the attribute, or the element
              else if (type === 0x21) { if (attr === null && (depth !== 1 || wanted())) fragment(at, at + len, base + n, level + 1); }
              else if (part === 1) system(null, type, at, len);
              else if (pairs === null || depth === 0) break;
              else if (type & 0x80) {
                const list = several(type & 0x7f, at, len);
                if (attr !== null) attrText += list.join(", "); else many[depth] = many[depth] === null ? list : many[depth].concat(list);
              } else if (attr !== null) attrText += text(type, at, len);
              else body[depth] += text(type, at, len);
              break;
            }
          }
        }
      }

      const origin = (id) => origins.get(id) || origins.set(id, fileName + ", event " + id).get(id);
      function add(t, kind, made, id) {
        const e = { t, kind, what: made.what, who: String(made.who || "").slice(0, 300), path: String(made.path || "").slice(0, 2000), detail: flat(made.detail).slice(0, 300), from: origin(id) };
        if (made.command) e.command = String(made.command).slice(0, 4000);
        events.push(e);
        if (events.length >= KEEP * 2) trim();
      }
      function trim() {
        events.sort((x, y) => x.t - y.t);
        if (events.length > KEEP) { dropped += events.length - KEEP; events.splice(0, events.length - KEEP); }
      }
      // The values by name; one with no name by its place; one whose name comes twice has both, with a comma.
      function named(list) {
        const data = {};
        for (let i = 0, place = 0; i < list.length; i += 2) {
          const nm = list[i] === null ? place++ : list[i];
          data[nm] = nm in data ? data[nm] + ", " + list[i + 1] : list[i + 1];
        }
        return data;
      }

      // One event: "**", its length, its number, when it was written, binary XML, its length again.
      function record(p, len) {
        rProvider = rChannel = rComputer = rSid = "";
        rId = -1; rLevel = 0; rT = 0; rFrac = 0;
        pairs = null; depth = 0; part = 0; attr = null; stop = false; work = 0;
        fragment(p + 24, p + len - 4, 0, 0);
        if (!(rId >= 0)) throw BAD;
        if (!rT) stamp(p + 16);
        records++;
        ids.set(rId, (ids.get(rId) || 0) + 1);
        if (channels.size < 500 || channels.has(rChannel)) channels.set(rChannel, (channels.get(rChannel) || 0) + 1);
        if (rT) { if (!oldest || rT < oldest) oldest = rT; if (rT > newest) newest = rT; }
        const list = rows(rChannel, rId);
        if (!list && !each) return;
        const e = { provider: rProvider, id: rId, t: rT, channel: rChannel, computer: rComputer, sid: rSid, data: named(pairs || []) };
        if (each) each(Object.assign({ record: u32(p + 12) * 4294967296 + u32(p + 8), level: rLevel, frac: rFrac, values: pairs || [] }, e));
        if (!list || !rT) return;
        for (const row of list) {
          if (row.provider && row.provider !== rProvider.toLowerCase()) continue;
          const made = row.make(e.data, e, memory);
          if (made) add(rT, row.kind, made, rId);
        }
        while (memory.late.length) add(...memory.late.pop()); // what a row was holding back and has let go of
      }

      // One block: a header of 512 bytes with its table of names and of templates, then events one after another.
      function chunk(bytes, n) {
        b = bytes; size = n;
        if (!magic(0, "ElfChnk")) {
          for (let i = 0; i < n; i++) if (b[i]) { damaged++; return; } // a block of zeros is one Windows has not used yet
          return;
        }
        names.clear(); templates.clear();
        spent = 0; compiled = 0;
        let free = u32(48), p = 512;
        if (free < 512 || free > n) free = n;
        const event = (at) => { const len = u32(at + 4); return u32(at) === 0x2a2a && len >= 28 && at + len <= n && u32(at + len - 4) === len; };
        while (p + 28 <= free) {
          if (event(p)) {
            const len = u32(p + 4);
            if (spent > BLOCK) unread++;
            else { try { record(p, len); } catch (e) { unread++; } spent += work; }
            p += len;
            continue;
          }
          // Not a whole event. Look for the next one: they start on a multiple of 8. What follows the last
          // event of a file that was cut short is not counted, because the note about the file says so.
          const lost = p;
          do p += 8; while (p + 28 <= free && !event(p));
          if (p + 28 <= free || (u32(lost) === 0x2a2a && n === CHUNK)) unread++;
        }
      }

      function push(bytes) {
        let p = 0;
        if (stage === 2) return;
        if (stage === 0) {
          while (p < bytes.length) {
            const take = Math.min(need - have, bytes.length - p);
            carry.set(bytes.subarray(p, p + take), have);
            have += take; p += take;
            if (have < need) return;
            if (need === 44) {
              b = carry; size = 44;
              if (!magic(0, "ElfFile")) { stage = 2; return; }
              headSize = u16(40);
              if (headSize < 128 || headSize > CHUNK) headSize = 4096;
              need = headSize;
            } else { stage = 1; have = 0; break; }
          }
          if (stage !== 1) return;
        }
        while (p < bytes.length) {
          if (!have && bytes.length - p >= CHUNK) { chunk(bytes.subarray(p, p + CHUNK), CHUNK); p += CHUNK; continue; }
          const take = Math.min(CHUNK - have, bytes.length - p);
          carry.set(bytes.subarray(p, p + take), have);
          have += take; p += take;
          if (have === CHUNK) { have = 0; chunk(carry, CHUNK); }
        }
      }

      function end() {
        if (stage === 2) return null;
        if (stage === 0) {
          b = carry; size = have;
          if (have < 8 || !magic(0, "ElfFile")) return null;
          cut = true;
        } else if (have) {
          cut = true;
          carry.fill(0, have);
          if (have >= 512) chunk(carry, have);
          have = 0;
        }
        for (const block of memory.blocks.values()) memory.late.push(block.done());
        for (const host of memory.hosts.values()) memory.late.push(host);
        while (memory.late.length) add(...memory.late.pop());
        memory.blocks.clear(); memory.hosts.clear();
        trim();
        let channel = "", most = 0;
        for (const [name, n] of channels) if (n > most) { most = n; channel = name; }
        const notes = [];
        if (!records) notes.push("The log has no events in it.");
        if (cut) notes.push("The file ends part-way through, so the events after that are missing.");
        if (damaged) notes.push(damaged === 1 ? "1 block of the log is damaged and was skipped." : count(damaged) + " blocks of the log are damaged and were skipped.");
        if (unread) notes.push(unread === 1 ? "1 event could not be read." : count(unread) + " events could not be read.");
        if (dropped) notes.push(count(dropped) + " older events were left out of the time line. The newest " + count(KEEP) + " are kept.");
        return { what: logName(channel || (records ? "" : String(fileName).replace(/\.evtx$/i, "").replace(/%4/g, "/").replace(/^the event log$/, ""))),
          records, from: oldest, to: newest, notes, events,
          counts: [...ids].sort((x, y) => y[1] - x[1] || x[0] - y[0]).slice(0, 40) };
      }

      return { push, end };
    }

    function read(bytes, where, each) {
      const log = open(where, each);
      log.push(bytes);
      return log.end();
    }

    return { read, open };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).evtx = reader;
})(typeof window !== "undefined" ? window : globalThis);
