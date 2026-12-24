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
//
// Logs of other remote access tools. A line that nobody has described in full is written as far as its description goes.
//   make.teamviewerLog([{ t: 1773358800, zone: 60 }, { t: 1773358800, came: "1002003004", name: "SAMPLE-PC", fixed: true },   // TeamViewer15_Logfile.log
//     { t: 1773358800, went: "1002003005" }, { t: 1773358800, wrote: "C:\\Temp\\a.exe" }, { t: 1773358800, sent: "C:\\Finance\\b.xlsx" },   // zone: minutes ahead of UTC,
//     { t: 1773358800, punch: "203.0.113.7:50123" }, { t: 1773358800, denied: "dynamic" }, { t: 1773358800, refused: "1002003006", name: "X" }])   // written in the first line
//   make.splashtop([{ t: 1773358800, computer: "SAMPLE-PC", name: "s.sample", ip: "203.0.113.7" }, { t: 1773358800, upload: "C:\\Temp\\a.exe" }])   // SPLog.txt; or download
//   make.splashtopFiles([{ t: 1773358800, file: "a.zip", kb: 120, upload: true, user: "s.sample", ip: "203.0.113.7" }])   // FTCLog.txt
//   make.supremo([{ t: 1773358800, says: "[Incoming] SAMPLE-PC" }])        // Supremo.00.Incoming.log, .Client.log, .FileTransfer.log
//   make.ultraviewer([{ t: 1773358800, id: "10 200 300", name: "SAMPLE-PC", way: "" }])   // Connection_IN_Log.txt, or with way: "in" or "out" ConnectionLog.Log
//   make.remoteUtilities([{ t: 1773358800, id: 1002, says: "Incoming ID connection from 203.0.113.7" }])   // rut_log_2026-03.html
//   make.ammyy([{ t: 1773358800, id: "10200300" }])                      // AMMYY\access.log
//   make.rustdesk([{ t: 1773358800, from: "203.0.113.7:50123", zone: 0 }, { t: 1773358800, bad: "203.0.113.8" }])   // RustDesk\log\server\RustDesk_rCURRENT.log
//   make.rustdeskSettings({ "custom-rendezvous-server": "relay.example.com", key: "made-up" })   // RustDesk2.toml
//   make.atera([{ t: 1773358800, command: "whoami /all" }])              // AteraAgent\Packages\AgentPackageRunCommandInteractive\log.txt
//   make.simplehelp(["https://help.example.com:443"])                    // JWAppsSharedConfig\serviceconfig.xml
//   make.mesh({ MeshName: "Example", MeshServer: "wss://mesh.example.com:443/agent.ashx", MeshID: "0x00" })   // meshagent.msh
//   make.netsupport({ gateway: "gate.example.com:443", key: "made-up" })   // client32.ini
//   make.screenconnect({ host: "relay.example.com", port: 443, ip: "203.0.113.9", t: 1773358800, key: "made-up" })   // ScreenConnect Client (0a1b)\user.config
//   make.logmein([{ t: 1773358800, user: "s.sample", ip: "203.0.113.7" }])   // LogMeIn\LogMeIn.log
//   make.action1([{ t: 1773358800, says: "[REMOTE_SESSION_CONNECT]" }])   // Windows\Action1\action1_log_1.log
//   make.level([{ t: 1773358800, says: "{\"Action\":\"terminal/start\"}" }])   // Program Files\Level\level.log
//   make.tightvnc([{ t: 1773358800, ip: "203.0.113.7" }])                // TightVNC\Server\Logs\tvnserver.log
//   make.ultravnc([{ t: 1773358800, ip: "203.0.113.7", bad: false }])    // UltraVNC\mslogon.log
//   make.realvnc([{ t: 1773358800, ip: "203.0.113.7", port: 50123, user: "admin", bad: false }])   // vncserver.log
//   make.ngrok([{ t: 1773358800, url: "tcp://1.tcp.example.com:12345", addr: "localhost:3389" }, { t: 1773358800, from: "203.0.113.7:50123" }])   // ngrok.log
//   make.cloudflared([{ t: 1773358800, url: "made-up.trycloudflare.com" }, { t: 1773358800, id: "0a1b2c3d-…" }])   // cloudflared.log
//   make.tailscale([{ t: 1773358800, from: "192.0.2.5:50123", to: "192.0.2.6:3389" }, { t: 1773358800, got: "12.3 MB", ip: "192.0.2.5" }, { t: 1773358800, sent: true }])   // tailscale-service-….txt
//   make.sshd([{ t: 1773358800, user: "s.sample", ip: "203.0.113.7", how: "password", bad: false, unknown: false }, { t: 1773358800, file: "C:/Finance/b.xlsx", read: 1200, written: 0 }])   // sshd.log
//
// Windows' own text records.
//   make.pcaLaunch([{ t: 1773358800, path: "C:\\Temp\\a.exe" }])          // appcompat\pca\PcaAppLaunchDic.txt
//   make.pcaGeneral([{ t: 1773358800, sort: 2, path: "%USERPROFILE%\\a.exe", product: "", company: "", version: "", says: "" }])   // PcaGeneralDb0.txt, in UTF-16
//   make.mplog([{ t: 1773358800, image: "a.exe", files: 12, slow: "C:\\Temp\\b.zip" }, { t: 1773358800, threat: "HackTool:Win32/Example", file: "C:\\Temp\\a.exe" },   // MPLog-….log
//     { t: 1773358800, skip: "C:\\Temp" }])
//   make.firewall([{ t: 1773358800, act: "DROP", from: "203.0.113.7", to: "192.0.2.6", port: 3389, inward: true }])   // pfirewall.log
//   make.crash({ t: 1773358800, path: "C:\\Temp\\a.exe", module: "ntdll.dll", code: "c0000005", hang: false })   // Report.wer
//   make.transcript({ t: 1773358800, user: "FS01\\s.sample", host: "powershell.exe", commands: ["whoami", { t: 1773358860, text: "ipconfig" }] })   // PowerShell_transcript.….txt
//   make.table(["Name", "Value"], [["a", "b"]], ",")                     // any .csv, such as the collector's Live\processes.csv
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

    // ---- logs of other remote access tools
    const slash = (t) => day(t).replace(/-/g, "/"), american = (t) => { const [y, m, d] = day(t).split("-"), h = +clock(t).slice(0, 2); return `${m}/${d}/${y} ${String(h % 12 || 12).padStart(2, "0")}${clock(t).slice(2)} ${h < 12 ? "AM" : "PM"}`; };
    const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], syslog = (t) => `${MON[+day(t).slice(5, 7) - 1]} ${day(t).slice(8)} ${clock(t)}`;
    const offset = (m) => `${m < 0 ? "-" : "+"}${String(Math.floor(Math.abs(m) / 60)).padStart(2, "0")}:${String(Math.abs(m) % 60).padStart(2, "0")}`;
    function teamviewerLog(all) {
      const out = [], own = 1009008007;
      let zone = 0;
      for (const e of all) {
        if (e.zone !== undefined) { zone = e.zone; out.push(`Start:              ${slash(e.t + zone * 60)} ${clock(e.t + zone * 60)}.000 (UTC${zone < 0 ? "-" : "+"}${Math.floor(Math.abs(zone) / 60)}:${String(Math.abs(zone) % 60).padStart(2, "0")})`, "Version:            15.50.5", `ID:                 ${own}`, ""); continue; }
        const at = (n) => `${slash(e.t + zone * 60 + n)} ${clock(e.t + zone * 60 + n)}.${120 + n}  4100  4200`;
        if (e.came) out.push(`${at(0)} S0   CommandHandlerRouting[4]::CreatePassiveSession(): incoming session via GB-EXAMPLE-R001.teamviewer.com, protocol Port443`,
          ...(e.fixed === undefined ? [] : [`${at(1)} S0   AuthenticationPasswordLogin_Passive::RunAuthenticationMethod: authentication using ${e.fixed ? "fixed" : "dynamic"} password was successful`]),
          `${at(2)} G1   CPersistentParticipantManager::AddParticipant: [${own},1] type=3 name=OWN-PC`, `${at(2)} G1   CPersistentParticipantManager::AddParticipant: [${e.came},-700] type=6 name=${e.name}`);
        else if (e.went) out.push(`${at(0)} S0   SessionControl::ConnectAsync: Trying connection to ${e.went}, mode = 1`);
        else if (e.wrote) out.push(`${at(0)} G1   Write file ${e.wrote}`);
        else if (e.sent) out.push(`${at(0)} G1   Send file ${e.sent}`);
        else if (e.punch) out.push(`${at(0)} S0   UDPv4: punch received a=${e.punch}: (*)`);
        else if (e.denied) out.push(`${at(0)} S0   AuthenticationPasswordLogin_Passive::RunAuthenticationMethod: authentication using ${e.denied} password was denied`);
        else if (e.refused) out.push(`${at(0)} S0   CLoginServer::CheckIfConnectionIsAllowed: Partner ${e.refused} (${e.name}) not whitelisted`);
        else out.push(`${at(0)} S0   ${e.says || "Example"}`);
      }
      return file(out);
    }
    const splashtop = (all) => file(all.flatMap((e) => (e.upload || e.download ? [`<1>${syslog(e.t)} [SM_04020]:[FTC] ${e.upload ? "Upload" : "Download"}Request, fileID[1], filePath[${e.upload || e.download}], compresstyee[0]`, `<1>${syslog(e.t)} [SM_04020]:[FTC] On${e.upload ? "Upload" : "Download"}Request, fileID[1], filePath[${e.upload || e.download}], compresstyee[0]`]
      : [`<1>${syslog(e.t)} [AP_07144]:[Banner] Got client 1 public IP ${e.ip}`, `<1>${syslog(e.t)} [SM_04020]:[Auth-L] ok, client (${e.computer}) can connect to AV server`, `<1>${syslog(e.t + 1)} [SM_04020]:[CoreMgr] disp name ${e.name}`])));
    const splashtopFiles = (all) => file(all.map((e) => `${day(e.t)} ${clock(e.t)} ${e.file} ${e.kb} KB ${e.upload ? "Upload" : "Download"} Completed ${e.user} (${e.ip})`));
    const supremo = (all) => file(all.map((e) => `${day(e.t)} ${clock(e.t)}:120 ${e.says}`));
    const ultraviewer = (all) => file(all.map((e) => [american(e.t), ...(e.way ? [e.way] : []), e.id, ...(e.name ? [e.name] : [])].join("|")));
    const remoteUtilities = (all) => file(["<html><body><table>", ...all.map((e) => `<tr><td>${british(e.t)}.120</td><td>${e.id}</td><td>${xml(e.says)}</td></tr>`), "</table></body></html>"]);
    const ammyy = (all) => file(all.flatMap((e) => [`${day(e.t).replace(/-/g, "")}-${clock(e.t)}.120000 [00001004] Passed authorization remoteId=${e.id}`, `${day(e.t).replace(/-/g, "")}-${clock(e.t + 9)}.120000 [00001004] ENDED authorized session, bytes recv/send = 1200 / 3400`]));
    const rustdesk = (all) => bytes(all.map((e) => { const z = e.zone || 0, at = e.t + z * 60; return `[${day(at)} ${clock(at)}.120000 ${offset(z)}] ${e.bad ? "WARN" : "DEBUG"} [src/server/connection.rs:300] ${e.bad ? `Temporary password rotated after too many consecutive wrong attempts: failures=10, ip=${e.bad}` : `#1001 Connection opened from ${e.from}.`}\n`; }).join(""));
    const rustdeskSettings = (o) => bytes(`rendezvous_server = '${o["custom-rendezvous-server"] || "rs.example.com"}:21116'\nnat_type = 1\nserial = 0\n\n[options]\n${Object.entries(o).map(([k, v]) => `${k} = '${v}'\n`).join("")}`);
    const atera = (all) => file(all.flatMap((e) => [`${day(e.t).split("-").reverse().join("/")} ${clock(e.t)} Command: ${e.command}`, `${day(e.t).split("-").reverse().join("/")} ${clock(e.t + 1)} ReadStreamOutputAndWrite Message: ok`]));
    const simplehelp = (all) => file(['<?xml version="1.0" encoding="UTF-8"?>', "<ServiceConfig>", ...all.map((u) => `<ConnectTo url="${xml(u)}"/>`), "</ServiceConfig>"]);
    const mesh = (o) => file(Object.entries({ MeshName: "Example", MeshType: 2, MeshID: "0x" + filler("mesh", 40), ServerID: filler("server", 40), ...o }).map(([k, v]) => `${k}=${v}`));
    const netsupport = (o) => file(["0x0a1b2c3d", "", "[Client]", "_present=1", "silent=1", "", "[HTTP]", `GatewayAddress=${o.gateway}`, "Port=443", `GSK=${o.key}`]);
    const screenconnect = (o) => file(['<?xml version="1.0" encoding="utf-8"?>', "<configuration>", "  <ScreenConnect.ApplicationSettings>", ...(o.ip ? ['    <setting name="HostToAddressMap" serializeAs="String">', `      <value>${o.host}-${o.ip}-${o.t * 1000}</value>`, "    </setting>"] : []),
      '    <setting name="ClientLaunchParametersConstraint" serializeAs="String">', `      <value>?e=Access&amp;y=Guest&amp;h=${o.host}&amp;p=${o.port}&amp;k=${o.key}</value>`, "    </setting>", "  </ScreenConnect.ApplicationSettings>", "</configuration>"]);
    const logmein = (all) => file(all.map((e) => `${day(e.t)} ${clock(e.t)}.120 - Info - LogMeIn - ${e.user} - 4100 - 4200 - Session - User ${e.user} has successfully logged on from IP address ${e.ip}`));
    const action1 = (all) => file(all.map((e) => `${day(e.t).replace(/-/g, "").slice(2)} ${clock(e.t)} 4100 ${e.says}`));
    const level = (all) => file(all.map((e) => `${day(e.t)} ${clock(e.t)}.120 ${e.says}`));
    const tightvnc = (all) => file(all.flatMap((e) => [`[4100/ 4200] ${day(e.t)} ${clock(e.t)} + Incoming rfb connection from ${e.ip} to port 5900`, `[4100/ 4200] ${day(e.t)} ${clock(e.t)} ! Client #1 connected`]));
    const ultravnc = (all) => file(all.map((e) => { const [y, m, d] = day(e.t).split("-"); return `${+d}/${+m}/${y} ${clock(e.t).slice(0, 5)}\t${e.bad ? "Invalid attempt from client" : "Connection received from"} ${e.ip}`; }));
    const realvnc = (all) => file(all.flatMap((e) => [["connected", ""], e.bad ? ["disconnected", " ([AuthFailure] Either the username was not recognised, or the password was incorrect)"] : ["authenticated", `, as ${e.user} (f permissions)`]].map(([what, more], i) => `${iso(e.t + i).slice(0, 23)}Z SAMPLE-PC vncserver[4100]: Connections: ${what}: ${e.ip}::${e.port} (TCP)${more}`)));
    const ngrok = (all) => bytes(all.map((e) => `t=${iso(e.t).slice(0, 19)}+0000 lvl=info ${e.from ? `msg="join connections" obj=join id=0a1b2c l=127.0.0.1:3389 r=${e.from}` : `msg="started tunnel" obj=tunnels name=command_line addr=${e.addr} url=${e.url}`}\n`).join(""));
    const cloudflared = (all) => bytes(all.map((e) => `${iso(e.t).slice(0, 19)}Z INF ${e.url ? `|  https://${e.url}                      |` : e.id ? `Starting tunnel tunnelID=${e.id}` : "Registered tunnel connection connIndex=0 connection=0a1b2c3d-0000-4000-8000-000000000001 event=0 ip=198.51.100.9 location=lhr01 protocol=quic"}\n`).join(""));
    const tailscale = (all) => bytes(all.map((e) => `${iso(e.t).slice(0, 23)}Z: ${e.from ? `[v1] Accept: TCP{${e.from} > ${e.to}} 52 tcp ok` : e.got ? `peerapi: got put of ${e.got.replace(" ", "")} in 1.2s from ${e.ip}/s-sample` : "localapi: [PUT] /localapi/v0/file-put/n0A1B2C/report.xlsx"}\n`).join(""));
    const sshd = (all) => file(all.map((e) => `4100 ${day(e.t)} ${clock(e.t)}.120 ${e.file ? `close "${e.file}" bytes read ${e.read || 0} written ${e.written || 0}` : `${e.bad ? "Failed" : "Accepted"} ${e.how || "password"} for ${e.unknown ? "invalid user " : ""}${e.user} from ${e.ip} port 50123 ssh2`}`));

    // ---- Windows' own text records
    const pcaLaunch = (all) => file(all.map((e) => `${e.path}|${day(e.t)} ${clock(e.t)}.120`));
    const pcaGeneral = (all) => wide(all.map((e) => [`${day(e.t)} ${clock(e.t)}.120`, e.sort, e.path, e.product || "", e.company || "", e.version || "", "0006" + filler(e.path, 40).toLowerCase(), e.says || ""].join("|") + "\n").join("")).slice(2);
    const mplog = (all) => wide(["Microsoft Security Client Version 4.18", "", ...all.map((e) => `${iso(e.t)} ${e.image ? `ProcessImageName: ${e.image}, Pid: 4100, TotalTime: 900, Count: ${e.files}, MaxTime: 300, MaxTimeFile: ${e.slow}, EstimatedImpact: 9%` : e.threat ? `DETECTION_ADD ${e.threat} file:${e.file}` : e.skip ? `[Exclusion] ${e.skip} -> ${e.skip}` : e.says}`)].map((l) => l + "\r\n").join(""));
    const firewall = (all) => file(["#Version: 1.5", "#Software: Microsoft Windows Firewall", "#Time Format: Local", "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path", "",
      ...all.map((e) => `${day(e.t)} ${clock(e.t)} ${e.act} TCP ${e.from} ${e.to} 50123 ${e.port} 0 - 0 0 0 - - - ${e.inward ? "RECEIVE" : "SEND"}`)]);
    const crash = (o) => wide(["Version=1", `EventType=${o.hang ? "AppHangB1" : "APPCRASH"}`, `EventTime=${(BigInt(o.t) + 11644473600n) * 10000000n}`, "ReportType=2", "Sig[0].Name=Application Name", `Sig[0].Value=${o.path.split("\\").pop()}`, "Sig[3].Name=Fault Module Name", `Sig[3].Value=${o.module || ""}`, "Sig[6].Name=Exception Code", `Sig[6].Value=${o.code || ""}`,
      `FriendlyEventName=${o.hang ? "Stopped responding and was closed" : "Stopped working"}`, `AppName=${o.path.split("\\").pop()}`, `AppPath=${o.path}`].map((l) => l + "\r\n").join(""));
    function transcript(o) {
      const bar = "**********************", packed = (t) => (day(t) + clock(t)).replace(/\D/g, "");
      return file([bar, "Windows PowerShell transcript start", `Start time: ${packed(o.t)}`, `Username: ${o.user}`, `RunAs User: ${o.user}`, "Configuration Name: ", "Machine: FS01 (Microsoft Windows NT 10.0.20348.0)", `Host Application: ${o.host || "powershell.exe"}`, "Process ID: 4100", "PSVersion: 5.1.20348.1", bar,
        ...o.commands.flatMap((c) => (typeof c === "string" ? [`PS C:\\> ${c}`, "example answer"] : [bar, `Command start time: ${packed(c.t)}`, bar, `PS C:\\> ${c.text}`, "example answer"])), bar, "Windows PowerShell transcript end", `End time: ${packed(o.t + 600)}`, bar]);
    }
    const table = (names, rows, by) => file([names, ...rows].map((r) => r.map((v) => { const s = String(v === undefined || v === null ? "" : v); return /["\r\n]/.test(s) || s.includes(by || ",") ? `"${s.replace(/"/g, '""')}"` : s; }).join(by || ",")));

    return { anydeskSessions, anydeskTrace, teamviewerIn, teamviewerOut, rclone, rcloneLocked, setupLog, hosts, rdp, knownHosts, authorizedKeys, filezilla, winscp,
      teamviewerLog, splashtop, splashtopFiles, supremo, ultraviewer, remoteUtilities, ammyy, rustdesk, rustdeskSettings, atera, simplehelp, mesh, netsupport, screenconnect, logmein, action1, level, tightvnc, ultravnc, realvnc, ngrok, cloudflared, tailscale, sshd,
      pcaLaunch, pcaGeneral, mplog, firewall, crash, transcript, table };
  };
})(typeof window !== "undefined" ? window : globalThis);
