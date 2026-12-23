// Writes made-up text evidence files in the real formats, for the demo and the tests. docs/evidence/text.js reads
// them. Each returns a Uint8Array. Times are Unix seconds, UTC. The names below are what each file must be called.
//
//   const make = TRAWL_MAKERS.text();
//
//   make.anydeskSessions([{ t: 1773358800, how: "User", id: "100200300", alias: "s.sample@ad", out: false }])   // connection_trace.txt
//     // how: "User", "Password" or "REJECTED"
//   make.anydeskTrace([{ t: 1773358800, from: "203.0.113.7:50123" },     // ad.trace, ad_svc.trace: an address,
//     { t: 1773358801, accepted: true }, { t: 1773358900, sent: "C:\\Finance" },   // a request accepted, files sent from a folder,
//     { t: 1773358950, received: true }, { t: 1773358960, copied: true },          // a download, files copied and pasted,
//     { t: 1773358999, says: "main - Example" }])                                  // or any other line
//   make.teamviewerIn([{ id: "1002003004", name: "SAMPLE-PC", t: 1773358800, end: 1773360600, account: "j.example", sort: "RemoteControl" }])   // Connections_incoming.txt
//   make.teamviewerOut([{ id: "1002003004", t: 1773358800, end: 1773360600, account: "j.example", sort: "FileTransfer" }])   // Connections.txt
//   make.rclone({ backup: { type: "sftp", host: "files.example.com", user: "s.sample", pass: "made-up" } })   // rclone.conf
//   make.rcloneLocked()                                                  // rclone.conf, encrypted
//   make.setupLog([{ t: 1773358800, id: "USBSTOR\\Disk&Ven_Example&Prod_Flash_Drive&Rev_1.00\\AA00112233&0", failed: false }])
//     // setupapi.dev.log: t is written as it stands, as the machine's own local time
//   make.hosts([["203.0.113.9", "update.example.com"]])                  // Windows\System32\drivers\etc\hosts
//   make.rdp({ "full address": "198.51.100.20", username: "FS01\\s.sample" })   // Default.rdp, in UTF-16
//   make.knownHosts([{ host: "files.example.com", type: "ssh-ed25519" }, { hashed: true }])   // .ssh\known_hosts
//   make.authorizedKeys([{ type: "ssh-ed25519", comment: "s.sample@laptop", options: "" }])   // .ssh\authorized_keys
//   make.filezilla([{ host: "ftp.example.com", port: 21, protocol: 0, user: "s.sample", pass: "made-up", name: "Example" }], "sites")
//     // sitemanager.xml, or with "recent" recentservers.xml. protocol: 0 is FTP, 1 is SFTP
//   make.winscp([{ name: "Example", host: "files.example.com", port: 2222, user: "s.sample", protocol: 5, pass: "made-up" }])   // WinSCP.ini
//     // protocol: 0 is SCP, 5 is FTP, 6 is WebDAV, SFTP when left out
(function (root) {
  "use strict";
  (root.TRAWL_MAKERS || (root.TRAWL_MAKERS = {})).text = function maker() {
    const bytes = (s) => new TextEncoder().encode(s);
    const file = (lines) => bytes(lines.map((l) => l + "\r\n").join(""));
    const wide = (s) => { const out = new Uint8Array(s.length * 2 + 2); out.set([0xff, 0xfe]); for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i * 2 + 2] = c & 255; out[i * 2 + 3] = c >> 8; } return out; };
    const iso = (t) => new Date(t * 1000).toISOString(), day = (t) => iso(t).slice(0, 10), clock = (t) => iso(t).slice(11, 19);
    const british = (t) => day(t).split("-").reverse().join("-") + " " + clock(t);
    const xml = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    // Made-up letters, always the same for the same words.
    const filler = (seed, n) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"; let h = 7, s = ""; for (const c of seed) h = (h * 31 + c.charCodeAt(0)) >>> 0; while (s.length < n) { h = (Math.imul(h, 1103515245) + 12345) >>> 0; s += A[(h >>> 16) % 62]; } return s; };
    const guid = (seed) => { let h = 7, s = ""; for (const c of seed) h = (h * 31 + c.charCodeAt(0)) >>> 0; while (s.length < 32) { h = (Math.imul(h, 1103515245) + 12345) >>> 0; s += ((h >>> 16) & 15).toString(16); } return `{${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}}`; };
    const key = (seed) => "AAAAC3NzaC1lZDI1NTE5AAAAI" + filler(seed, 43);

    const anydeskSessions = (all) => file(all.map((s) => `${s.out ? "Outgoing" : "Incoming"}    ${day(s.t)}, ${clock(s.t).slice(0, 5)}    ${(s.how || "User").padEnd(8)}    ${s.alias || s.id}    ${s.id}`));
    function anydeskTrace(all) {
      const said = (e) => (e.from ? ["lsvc", `anynet.any_socket - Logged in from ${e.from} on relay 0a1b2c3d.`] : e.accepted ? ["lsvc", "anynet.any_socket - Accepting the connect request."]
        : e.sent ? ["lctrl", `app.prepare_task - Preparing files in '${e.sent}'.`] : e.received ? ["front", "app.local_file_transfer - Download started (0)."]
          : e.copied ? ["lctrl", "app.ft_src_session - New session (0a1b2c3d)."] : ["front", e.says || "main - Example"]);
      return file(all.map((e) => { const [part, words] = said(e), at = words.indexOf(" - "); return `   info ${day(e.t)} ${clock(e.t)}.000 ${part.padStart(10)}   4100   4200    1 ${words.slice(0, at).padStart(32)}${words.slice(at)}`; }));
    }
    const session = (s, name) => [s.id, ...(name ? [s.name || ""] : []), british(s.t), british(s.end || s.t), s.account || "", s.sort || "RemoteControl", guid(s.id + s.t)].join("\t");
    const teamviewerIn = (all) => file(all.map((s) => session(s, true))), teamviewerOut = (all) => file(all.map((s) => session(s, false)));
    const rclone = (all) => bytes(Object.entries(all).map(([name, keys]) => `[${name}]\n${Object.entries(keys).map(([k, v]) => `${k} = ${v}\n`).join("")}\n`).join(""));
    const rcloneLocked = () => bytes("# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\n" + filler("locked", 200) + "\n");
    function setupLog(all) {
      const at = (t) => `${day(t).replace(/-/g, "/")} ${clock(t)}`;
      const out = ["[Device Install Log]", "     OS Version = 10.0.22631", "     Architecture = amd64", "", "[BeginLog]", ""];
      for (const d of all) out.push(`>>>  [Device Install (Hardware initiated) - ${d.id}]`, `>>>  Section start ${at(d.t)}.120`, "     dvi: {Core Device Install}", "     dvi: {Core Device Install - exit(0x00000000)}", `<<<  Section end ${at(d.t + 1)}.480`, `<<<  [Exit status: ${d.failed ? "FAILURE(0x00000002)" : "SUCCESS"}]`, "", "");
      return file(out);
    }
    const hosts = (all) => file(["# Made-up copy of a hosts file.", "#", "#\t127.0.0.1       localhost", "#\t::1             localhost", "", ...all.map(([address, ...names]) => `${address}\t${names.join(" ")}`)]);
    const rdp = (o) => wide(Object.entries({ "screen mode id": 2, "use multimon": 0, "full address": "", ...o }).map(([k, v]) => `${k}:${typeof v === "number" ? "i" : /^password/.test(k) ? "b" : "s"}:${v}\r\n`).join(""));
    const knownHosts = (all) => bytes(all.map((h, i) => `${h.hashed ? `|1|${filler("salt" + i, 27)}=|${filler("name" + i, 27)}=` : h.host} ${h.type || "ssh-ed25519"} ${key("host" + i)}\n`).join(""));
    const authorizedKeys = (all) => bytes(all.map((k, i) => `${k.options ? k.options + " " : ""}${k.type || "ssh-ed25519"} ${key("key" + i)}${k.comment ? " " + k.comment : ""}\n`).join(""));
    function filezilla(all, sort) {
      const tag = sort === "recent" ? "RecentServers" : "Servers", out = ['<?xml version="1.0" encoding="UTF-8"?>', '<FileZilla3 version="3.66.0" platform="windows">', `\t<${tag}>`];
      for (const s of all) {
        out.push("\t\t<Server>", `\t\t\t<Host>${xml(s.host)}</Host>`, `\t\t\t<Port>${s.port || 21}</Port>`, `\t\t\t<Protocol>${s.protocol || 0}</Protocol>`, "\t\t\t<Type>0</Type>", ...(s.user ? [`\t\t\t<User>${xml(s.user)}</User>`] : []),
          ...(s.pass ? [`\t\t\t<Pass encoding="base64">${btoa(s.pass)}</Pass>`] : []), `\t\t\t<Logontype>${s.pass ? 1 : 0}</Logontype>`, ...(sort === "recent" ? [] : [`\t\t\t<Name>${xml(s.name || s.host)}</Name>`]), "\t\t</Server>");
      }
      return file([...out, `\t</${tag}>`, "</FileZilla3>"]);
    }
    const winscp = (all) => file(["[Configuration\\Interface]", "RandomSeedFile=%25APPDATA%25%5Cwinscp.rnd", "", ...all.flatMap((s) => [`[Sessions\\${encodeURIComponent(s.name || `${s.user}@${s.host}`)}]`, `HostName=${s.host}`, ...(s.port ? [`PortNumber=${s.port}`] : []), `UserName=${encodeURIComponent(s.user || "")}`, ...(s.protocol === undefined ? [] : [`FSProtocol=${s.protocol}`]), ...(s.pass ? [`Password=${s.pass}`] : []), ""])]);

    return { anydeskSessions, anydeskTrace, teamviewerIn, teamviewerOut, rclone, rcloneLocked, setupLog, hosts, rdp, knownHosts, authorizedKeys, filezilla, winscp };
  };
})(typeof window !== "undefined" ? window : globalThis);
