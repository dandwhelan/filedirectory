// Runs docs/evidence/text.js in Node on made-up files and prints what it read, as JSON.
// tests/test_evidence_text.py reads it. Every name, number and address here is made up.
// Usage: node evidence_text.js <repo> read      every kind of file, in several encodings
//        node evidence_text.js <repo> look      what is shown when a file is opened
//        node evidence_text.js <repo> damaged [part] [parts]   cut short, scrambled and hostile files: nothing may hang or crash
//        node evidence_text.js <repo> large     a 20 MB AnyDesk log, and a table and a log of 40 MB to open
const path = require("path");
const [root, what] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "text.js"));
require(path.resolve(root, "docs", "evidence", "text.make.js"));
// As the worker gets them: from their text alone.
const R = new Function("return (" + window.TRAWL_READERS.text.toString() + ")()")();
const M = new Function("return (" + window.TRAWL_MAKERS.text.toString() + ")()")();

const at = (text) => Date.parse(text.replace(" ", "T") + "Z") / 1000;
const T = at("2026-03-12 23:40:00"), HOME = "Users\\j.example", S = "S3CR3T-NEVER-SHOWN", ID = "ACC3SS-NEVER-SHOWN"; // a password, and the public half of a cloud store's sign-in
const place = (name, folder, user) => ({ path: "C/" + folder.replace(/\\/g, "/") + "/" + name, folder, name, user: user || "", created: 0, modified: T });
const STICK = "Disk&Ven_Example&Prod_Flash_Drive&Rev_1.00";

const FILES = {
  sessions: [place("connection_trace.txt", "ProgramData\\AnyDesk"), M.anydeskSessions([
    { t: T, id: "100200300", alias: "s.sample@ad" }, { t: T + 60, how: "Password", id: "100200301" }, { t: T + 120, how: "REJECTED", id: "100200302" }, { t: T + 180, id: "100200303", out: true }])],
  trace: [place("ad_svc.trace", "ProgramData\\AnyDesk"), M.anydeskTrace([
    { t: T, from: "203.0.113.7:50123" }, { t: T + 1, accepted: true }, { t: T + 2, says: "main - Password set to " + S }, { t: T + 60, sent: "C:\\Finance\\Payroll" }, { t: T + 90, received: true }, { t: T + 95, copied: true },
    { t: T + 99, says: "app.example - Logged in from 203.0.113.99:1" }])],
  userTrace: [place("ad.trace", HOME + "\\AppData\\Roaming\\AnyDesk", "j.example"), M.anydeskTrace([{ t: T, from: "[2001:db8::7]:7070" }, { t: T + 5, sent: "C:\\x - Logged in from 203.0.113.98:1 on" }])],
  tvIn: [place("Connections_incoming.txt", "Program Files\\TeamViewer"), M.teamviewerIn([{ id: "1002003004", name: "SAMPLE PC 2", t: T, end: T + 1800, account: "j.example" }])],
  tvOut: [place("Connections.txt", HOME + "\\AppData\\Roaming\\TeamViewer", "j.example"), M.teamviewerOut([{ id: "1002003005", t: T, end: T + 600, account: "j.example", sort: "FileTransfer" }])],
  tvLog: [place("TeamViewer15_Logfile.log", "Program Files\\TeamViewer"), M.teamviewerLog([{ t: T, zone: 60 }, { t: T, came: "1002003004", name: "SAMPLE PC 2", fixed: true }, { t: T + 30, punch: "203.0.113.7:50123" }, { t: T + 31, punch: "203.0.113.7:50124" },
    { t: T + 60, wrote: "C:\\Temp\\a.exe" }, { t: T + 70, sent: "C:\\Finance\\b.xlsx" }, { t: T + 80, says: "Password set to " + S }, { t: T + 600, denied: "dynamic" }, { t: T + 700, refused: "1002003006", name: "OTHER" }, { t: T + 800, went: "1002003005" }, { t: T + 810, went: "1002003005" }])],
  tvLogBare: [place("TeamViewer15_Logfile_OLD.log", "Program Files\\TeamViewer"), M.teamviewerLog([{ t: T, came: "1002003004", name: "SAMPLE PC 2" }])],
  rclone: [place("rclone.conf", HOME + "\\AppData\\Roaming\\rclone", "j.example"), M.rclone({
    drop: { type: "sftp", host: "files.example.com", user: "s.sample", pass: S, key_file_pass: S, key_pem: S },
    s3box: { type: "s3", provider: "Example", access_key_id: S, secret_access_key: S, region: "eu-west-1", endpoint: `https://u:${S}@s3.example.com/a?sig=${S}` },
    dav: { type: "webdav", url: `https://dav.example.com/s/${S}1234#${S}`, bearer_token: S, pass: S },
    odd: { type: "webdav", url: `https://u:p/${S}@dav.example.com/` },
    drive: { type: "drive", client_id: S, client_secret: S, token: `{"access_token":"${S}"}`, team_drive: "0Example" },
    blob: { type: "azureblob", account: "examplestore", key: S, sas_url: `https://x.example.com/?sig=${S}` },
    b2: { type: "b2", account: ID, key: S },
    vault: { type: "crypt", remote: "drop:backup", password: S, password2: S },
    vault2: { type: "crypt", remote: `:sftp,host=files.example.com,pass=${S}:backup`, password: S },
    strange: { type: "sftp", ssh: S, description: S } })],
  rcloneLocked: [place("rclone.conf", HOME + "\\.config\\rclone", "j.example"), M.rcloneLocked()],
  setup: [place("setupapi.dev.log", "Windows\\INF"), M.setupLog([
    { t: T, id: `USBSTOR\\${STICK}\\AA00112233445566&0` }, { t: T + 5, id: `SWD\\WPDBUSENUM\\_??_USBSTOR#${STICK}#AA00112233445566&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}` },
    { t: T + 10, id: "USB\\VID_ABCD&PID_1234\\6&1a2b3c4d&0&2" }, { t: T + 15, id: "PCI\\VEN_ABCD&DEV_0001\\3&0" }, { t: T + 20, id: "HID\\VID_ABCD&PID_0002\\7&0" },
    { t: T + 25, id: "SCSI\\Disk&Ven_Example&Prod_Disk\\4&aa&0&000000", failed: true }, { t: T + 900, id: `USBSTOR\\${STICK}\\AA00112233445566&0` }])],
  hosts: [place("hosts", "Windows\\System32\\drivers\\etc"), M.hosts([["127.0.0.1", "localhost"], ["::1", "localhost"], ["0.0.0.0", "blocked.example.com"], ["203.0.113.9", "update.example.com", "www.example.com", "# " + S]])],
  hostsPlain: [place("hosts", "Windows\\System32\\drivers\\etc"), M.hosts([])],
  rdp: [place("Default.rdp", HOME + "\\Documents", "j.example"), M.rdp({ "full address": "198.51.100.20:3390", username: "FS01\\s.sample", gatewayhostname: "gate.example.com", "password 51": S })],
  known: [place("known_hosts", HOME + "\\.ssh", "j.example"), M.knownHosts([{ host: "files.example.com,198.51.100.7" }, { host: "files.example.com,198.51.100.7", type: "ecdsa-sha2-nistp256" }, { host: "[git.example.com]:2222", type: "ssh-rsa" }, { hashed: true }])],
  keys: [place("authorized_keys", HOME + "\\.ssh", "j.example"), M.authorizedKeys([{ comment: "s.sample@laptop" }, { type: "ssh-rsa", options: `command="run ssh-rsa ${S}",no-pty` }])],
  adminKeys: [place("administrators_authorized_keys", "ProgramData\\ssh"), M.authorizedKeys([{ comment: "kali@sample" }])],
  recent: [place("recentservers.xml", HOME + "\\AppData\\Roaming\\FileZilla", "j.example"), M.filezilla([{ host: "ftp.example.com", port: 21, user: "s.sample", pass: S }], "recent")],
  sites: [place("sitemanager.xml", HOME + "\\AppData\\Roaming\\FileZilla", "j.example"), M.filezilla([{ host: `u:${S}@files.example.com`, port: 2222, protocol: 1, user: "a&b", pass: S, name: "Drop <1>" }, { host: "s3.example.com", port: 443, protocol: 7, user: ID }], "sites")],
  winscp: [place("WinSCP.ini", HOME + "\\AppData\\Roaming", "j.example"), M.winscp([{ name: "Example site", host: "files.example.com", port: 2222, user: "s.sample", pass: S }, { host: "ftp.example.com", port: 21, protocol: 5, user: "s.sample", pass: S }, { name: "bucket", host: "s3.example.com", protocol: 7, user: ID }])],
  splashtop: [place("SPLog.txt", "Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\log"), M.splashtop([{ t: T - 300 * 86400, computer: "SAMPLE-PC", name: "s.sample@example.com", ip: "203.0.113.7" }, { t: T - 600, computer: "SAMPLE-PC", name: "s.sample@example.com", ip: "203.0.113.8" }, { t: T - 500, upload: "C:\\Temp\\a.exe" }, { t: T - 400, download: "C:\\Finance\\b.xlsx" }])],
  splashtopFiles: [place("FTCLog.txt", "ProgramData\\Splashtop\\Temp\\log"), M.splashtopFiles([{ t: T, file: "C:\\Temp\\a b.zip", kb: 120, upload: true, user: "s.sample", ip: "203.0.113.7" }, { t: T + 5, file: "b.xlsx", kb: 3, user: "s.sample", ip: "203.0.113.7" }])],
  splashtopAgent: [place("agent_log.txt", "Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\log"), M.supremo([{ t: T, says: "password=" + S }, { t: T + 60, says: "end" }])],
  supremoIn: [place("Supremo.00.Incoming.log", "ProgramData\\SupremoRemoteDesktop\\Log"), M.supremo([{ t: T, says: "[Incoming] SAMPLE-PC" }, { t: T + 5, says: "[Incoming] SAMPLE-PC" }, { t: T + 900, says: "[Incoming] Disconnected" }, { t: T + 1000, says: "[Incoming] password=" + S }])],
  supremoOut: [place("Supremo.00.Client.log", "ProgramData\\SupremoRemoteDesktop\\Log"), M.supremo([{ t: T, says: "Connected with ID 100 200 300" }])],
  supremoFiles: [place("Supremo.00.FileTransfer.log", "ProgramData\\SupremoRemoteDesktop\\Log"), M.supremo([{ t: T, says: "[File Transfer] Received file C:\\Temp\\a.exe" }, { t: T + 5, says: "[File Transfer] Sent file C:\\Finance\\b.xlsx" }])],
  ultraIn: [place("Connection_IN_Log.txt", HOME + "\\AppData\\Roaming\\UltraViewer", "j.example"), M.ultraviewer([{ t: T, id: "10 200 300", name: "SAMPLE-PC" }])],
  ultraLog: [place("ConnectionLog.Log", "Program Files (x86)\\UltraViewer"), M.ultraviewer([{ t: T, id: "10 200 300", way: "in" }, { t: T + 60, id: "10 200 301", way: "out" }])],
  rut: [place("rut_log_2026-03.html", "Program Files (x86)\\Remote Utilities - Host\\Logs"), M.remoteUtilities([{ t: T, id: 1002, says: "Incoming ID connection from 203.0.113.7" }, { t: T + 5, id: 1002, says: "Remote screen connection. 203.0.113.7. Started" }, { t: T + 90, id: 1002, says: "File transfer. 203.0.113.7. Started" }, { t: T + 99, id: 1002, says: "Remote screen connection. 203.0.113.7. Closed" }])],
  ammyy: [place("access.log", "ProgramData\\AMMYY"), M.ammyy([{ t: T, id: "10200300" }])],
  rustdesk: [place("RustDesk_rCURRENT.log", "Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log\\server"), M.rustdesk([{ t: T, from: "[::ffff:203.0.113.7]:50123", zone: 60 }, { t: T + 60, bad: "203.0.113.8", zone: 60 }])],
  rustdeskSet: [place("RustDesk2.toml", HOME + "\\AppData\\Roaming\\RustDesk\\config", "j.example"), M.rustdeskSettings({ "custom-rendezvous-server": "relay.example.com", key: S, "permanent-password": S })],
  atera: [place("log.txt", "Program Files\\ATERA Networks\\AteraAgent\\Packages\\AgentPackageRunCommandInteractive"), M.atera([{ t: T, command: "whoami /all" }, { t: T + 60, command: `net user backup2 ${S} /add` }])],
  ateraOther: [place("log.txt", "Program Files\\ATERA Networks\\AteraAgent\\Packages\\AgentPackageInternalPooler"), new TextEncoder().encode("12/03/2026 23:40:00 Pooler started\r\n13/03/2026 08:00:00 Pooler stopped\r\n")],
  simplehelp: [place("serviceconfig.xml", "ProgramData\\JWrapper-Remote Access\\JWAppsSharedConfig"), M.simplehelp(["https://help.example.com:443", `https://u:${S}@help2.example.com/`])],
  mesh: [place("meshagent.msh", "Program Files\\Mesh Agent"), M.mesh({ MeshServer: "wss://mesh.example.com:443/agent.ashx" })],
  netsupport: [place("client32.ini", "ProgramData\\NetSupport"), M.netsupport({ gateway: "gate.example.com:443", key: S })],
  screenconnect: [place("user.config", "Program Files (x86)\\ScreenConnect Client (0a1b2c3d4e5f)"), M.screenconnect({ host: "relay.example.com", port: 443, ip: "203.0.113.9", t: T, key: S })],
  logmein: [place("LogMeIn.log", "ProgramData\\LogMeIn"), M.logmein([{ t: T, user: "s.sample", ip: "203.0.113.7" }])],
  action1: [place("action1_log_1.log", "Windows\\Action1"), M.action1([{ t: T, says: "[REMOTE_SESSION_CONNECT]" }, { t: T + 60, says: "Loaded instance Deploy App: Example Tool" }])],
  level: [place("level.log", "Program Files\\Level"), M.level([{ t: T, says: '{"Action":"terminal/start"}' }, { t: T + 60, says: "Capturing whole desktop" }])],
  tightvnc: [place("tvnserver.log", "ProgramData\\TightVNC\\Server\\Logs"), M.tightvnc([{ t: T, ip: "203.0.113.7" }])],
  ultravnc: [place("mslogon.log", "Program Files\\uvnc bvba\\UltraVNC"), M.ultravnc([{ t: T, ip: "203.0.113.7" }, { t: T + 60, ip: "203.0.113.8", bad: true }])],
  realvnc: [place("vncserver.log", "ProgramData\\RealVNC-Service"), M.realvnc([{ t: T, ip: "203.0.113.7", port: 50123, user: "admin" }, { t: T + 60, ip: "203.0.113.8", port: 50124, bad: true }])],
  ngrok: [place("ngrok.log", HOME + "\\AppData\\Local\\ngrok", "j.example"), M.ngrok([{ t: T, url: "tcp://1.tcp.example.com:12345", addr: "localhost:3389" }, { t: T + 60, from: "203.0.113.7:50123" }])],
  ngrokSet: [place("ngrok.yml", HOME + "\\AppData\\Local\\ngrok", "j.example"), new TextEncoder().encode(`version: "2"\nauthtoken: ${S}\ntunnels:\n  rdp:\n    proto: tcp\n    addr: 3389\n    basic_auth:\n      - "u:${S}"\n`)],
  cloudflared: [place("cloudflared.log", "ProgramData\\cloudflared"), M.cloudflared([{ t: T, url: "made-up-words.trycloudflare.com" }, { t: T + 5 }, { t: T + 900, id: "0a1b2c3d-0000-4000-8000-000000000002" }])],
  cloudflaredSet: [place("config.yml", HOME + "\\.cloudflared", "j.example"), new TextEncoder().encode("tunnel: example\ncredentials-file: C:\\x\\y.json\ningress:\n  - hostname: rdp.example.com\n    service: rdp://localhost:3389\n")],
  tailscale: [place("tailscale-service-20260312T234000-1773358800.txt", "ProgramData\\Tailscale\\Logs"), M.tailscale([{ t: T, from: "192.0.2.5:50123", to: "192.0.2.6:3389" }, { t: T + 60, got: "12.3 MB", ip: "192.0.2.5" }, { t: T + 90, sent: true }])],
  sshd: [place("sshd.log", "ProgramData\\ssh\\logs"), M.sshd([{ t: T, user: "s.sample", ip: "203.0.113.7", how: "publickey" }, { t: T + 60, user: "admin", ip: "203.0.113.8", bad: true, unknown: true }, { t: T + 61, user: "admin", ip: "203.0.113.8", bad: true }, { t: T + 90, file: "/C:/Finance/b.xlsx", read: 1200 }, { t: T + 95, file: "/C:/Temp/a.exe", written: 900 }])],
  vncOther: [place("WinVNC.log", "Program Files\\UltraVNC"), new TextEncoder().encode("Thu Mar 12 23:40:00 2026 example\r\n")],
  chromeRemote: [place("host.json", "ProgramData\\Google\\Chrome Remote Desktop"), new TextEncoder().encode(JSON.stringify({ host_id: "example", host_name: "FS01", private_key: S, host_secret_hash: "hmac:" + S }))],
  pcaLaunch: [place("PcaAppLaunchDic.txt", "Windows\\appcompat\\pca"), M.pcaLaunch([{ t: T, path: "C:\\Temp\\a.exe" }, { t: T + 60, path: "C:\\Users\\j.example\\Downloads\\b c.exe" }])],
  pcaGeneral: [place("PcaGeneralDb0.txt", "Windows\\appcompat\\pca"), M.pcaGeneral([{ t: T, sort: 2, path: "%USERPROFILE%\\a.exe", product: "Example", company: "Example Ltd", version: "1.0", says: "Abnormal process exit with code 0x1" }, { t: T + 60, sort: 2, path: "%userprofile%\\a.exe" }, { t: T + 90, sort: 1, path: "C:\\Temp\\x.sys" }])],
  mplog: [place("MPLog-20260312-234000.log", "ProgramData\\Microsoft\\Windows Defender\\Support"), M.mplog([{ t: T, image: "a.exe", files: 12, slow: "C:\\Temp\\b.zip->c.txt" }, { t: T + 60, image: "A.exe", files: 3, slow: "C:\\Temp\\d.zip" }, { t: T + 70, threat: "HackTool:Win32/Example.A!dha", file: "C:\\Temp\\a.exe" }, { t: T + 71, threat: "HackTool:Win32/Example.A!dha", file: "C:\\Temp\\a.exe" }, { t: T + 80, skip: "C:\\Temp" }, { t: T + 85, skip: "C:\\Temp" }, { t: T + 90, says: "[Mini-filter] Blocked file: C:\\Temp\\e.exe. Process: C:\\Windows\\explorer.exe" }])],
  firewall: [place("pfirewall.log", "Windows\\System32\\LogFiles\\Firewall"), M.firewall([{ t: T, act: "DROP", from: "203.0.113.7", to: "192.0.2.6", port: 3389, inward: true }, { t: T + 1, act: "DROP", from: "203.0.113.7", to: "192.0.2.6", port: 3389, inward: true }, { t: T + 2, act: "ALLOW", from: "192.0.2.6", to: "198.51.100.9", port: 443 }, { t: T + 3, act: "ALLOW", from: "203.0.113.8", to: "192.0.2.6", port: 22, inward: true }])],
  crash: [place("Report.wer", "ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\AppCrash_a.exe_0a1b"), M.crash({ t: T, path: "C:\\Temp\\a.exe", module: "example.dll", code: "c0000005" })],
  transcript: [place("PowerShell_transcript.FS01.0a1b2c3d.20260312234000.txt", HOME + "\\Documents\\20260312", ""), M.transcript({ t: T, user: "FS01\\j.example", host: `powershell.exe -Command $password = '${S}'`, commands: ["whoami", { t: T + 60, text: `net use X: \\\\fs02\\c$ ${S} /user:admin` }, { t: T + 90, text: "Get-Process" }] })],
};

const enc = (s) => new TextEncoder().encode(s), text = (b) => new TextDecoder(b[0] === 0xff || !b[1] ? "utf-16le" : "utf-8").decode(b);
const utf16 = (s, bom, big) => { const b = Buffer.from((bom ? "\ufeff" : "") + s, "utf16le"); return new Uint8Array(big ? b.swap16() : b); };
// One file in every form it can come in.
const forms = (bytes) => { const s = text(bytes), unix = s.replace(/\r\n/g, "\n"); return { unix: enc(unix), windows: enc(unix.replace(/\n/g, "\r\n")), mark: enc("\ufeff" + s), utf16: utf16(s, true), utf16big: utf16(s, true, true), utf16bare: utf16(s, false), utf16bigBare: utf16(s, false, true) }; };

// Files to open. The secret is in every place one is kept: a column, a cell, a field, an attribute, an element, a line.
const KEY = `-----BEGIN RSA PRIVATE KEY-----\n${S}\n${S}\n-----END RSA PRIVATE KEY-----`, live = (name, names, rows) => [place(name, "Live"), M.table(names, rows)];
const OPEN = {
  processes: live("processes.csv", ["ProcessId", "ParentProcessId", "Name", "ExecutablePath", "CommandLine", "StartTime", "Owner", "SessionId"], [
    [4, 0, "System", "", "", "2026-03-12T23:40:00.1234567Z", "NT AUTHORITY\\SYSTEM", 0], [4100, 4, "a.exe", "C:\\Temp\\a.exe", `a.exe --password ${S} "x, y"`, "2026-03-12T23:41:00.1234567Z", "FS01\\s.sample", 1],
    [900, 4, "b.exe", "C:\\Temp\\b.exe", "b.exe " + "long ".repeat(100), "2026-03-12T23:39:00.1234567Z", "FS01\\s.sample", 1]]),
  connections: live("tcp_connections.csv", ["LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "State", "OwningProcess", "ProcessName", "CreationTime"], [
    ["192.0.2.6", 50123, "203.0.113.7", 443, "Established", 4100, "a.exe", "2026-03-12T23:41:00Z"], ["0.0.0.0", 3389, "0.0.0.0", 0, "Listen", 900, "svchost.exe", "0001-01-01T00:00:00"], ["192.0.2.6", 50124, "203.0.113.9", 80, "Established", 4100, "a.exe", "2026-03-12T23:42:00Z"]]),
  names: live("dns_cache.csv", ["Entry", "Name", "Type", "Status", "Section", "TimeToLive", "DataLength", "Data"], [["a.example.com", "a.example.com", 1, 0, 1, 60, 4, "192.0.2.1"], ["b.example.com", "b.example.com", 28, 0, 1, 1200, 16, "2001:db8::1"], ["c.example.com", "c.example.com", 1, 9003, 1, 9, 4, ""]]),
  software: live("installed_software.csv", ["DisplayName", "DisplayVersion", "Publisher", "InstallDate", "InstallLocation", "UninstallString", "Scope", "KeyName"], [["Example Tool", "1.10", "Example Ltd", "20260312", "C:\\Example\\", "x.exe /u", "Machine", "{0A1B}"], ["Other Tool", "1.9", "Example Ltd", "20260101", "C:\\Other\\", "", "Machine", "Other"]]),
  settings: live("rdp_settings.csv", ["Key", "Name", "Value"], [["HKLM\\SYSTEM\\Example", "fDenyTSConnections", "0"], ["HKLM\\SYSTEM\\Example", "PortNumber", "3389"], ["HKLM\\SYSTEM\\Example", "DefaultPassword", S]]),
  machine: live("system.csv", ["HostName", "Domain", "OSName", "OSBuild", "InstallDate", "LastBootUpTime", "TimeZoneId", "UtcOffsetMinutes"], [["FS01", "example.com", "Example Windows", 26100, "2026-01-01T00:00:00Z", "2026-03-12T23:40:00Z", "GMT Standard Time", 0]]),
  empty: live("smb_sessions.csv", ["SessionId", "ClientComputerName"], []),
  files: live("files.csv", ["Path", "Size", "Created", "Modified", "Accessed"], [["C:\\Finance\\b.xlsx", 1200, "2026-03-01T10:00:00Z", "2026-03-12T10:00:00Z", ""], ["C:\\Finance\\a.xlsx", 90, "2026-03-01T10:00:00Z", "2026-03-12T11:00:00Z", ""]]),
  export: [place("accounts.csv", "Backup"), enc(`sep=;\nUser name;Password;API key;PasswordLastSet;Notes\ns.sample;${S};${S};01/02/2026 10:00;"first line\npwd=${S}; end"\nj.example;"a ""quoted"" ${S}";;13/02/2026 10:00;"Authorization: Bearer ${S}"\n`)],
  tabs: [place("sizes.txt", "Backup"), enc("Name\tSize\tSeen\na.txt\t100\t2026-03-12 10:00:00\nb.txt\t9\t2026-03-12 11:00:00\nc.txt\t20\t2026-03-12 12:00:00\n")],
  json: [place("settings.json", "Backup"), enc(JSON.stringify({ name: "example", id: 1, password: S, ConnectionStrings: { Main: S }, tokens: [S, S], passwordRequired: true, options: [{ key: "apiKey", value: S }, { value: S, name: "db_password" }, { key: "colour", value: "red" }], note: `Authorization: Bearer ${S}`, pem: KEY, run: `tool.exe --token ${S}`, serial: "SERIAL" }).replace('"SERIAL"', "12345678901234567890"))],
  jsonCut: [place("cut.json", "Backup"), enc(`{"a": [1, {"b": 2, "client_secret": "${S}`)],
  jsonLines: [place("service.json", "Backup"), enc([["23:40:00", "info", "token"], ["23:41:00", "error", "key"], ["23:42:00", "info", "access_token"]].map(([t, l, k]) => JSON.stringify({ time: `2026-03-12T${t}Z`, level: l, [k]: S, msg: "at " + t })).join("\n") + "\n")],
  xml: [place("web.config", "inetpub\\wwwroot"), enc(`<?xml version="1.0"?>\n<configuration>\n  <connectionStrings><add name="main" connectionString="Server=192.0.2.9;Password=${S}"/></connectionStrings>\n  <!-- <add key="OldPassword" value="${S}"/> -->\n  <appSettings><add key="ApiKey" value="${S}"/><add key="Colour" value="red"/><add key="Other" value="Server=192.0.2.9;Password=&quot;${S}&quot;;"/></appSettings>\n  <setting name="Password" serializeAs="String"><value>${S}</value></setting>\n  <secret><![CDATA[${S}]]></secret>\n  <name>token</name><value>${S}</value>\n  <machineKey validationKey="${S}" decryptionKey="${S}"/>\n  <password>\n    ${S}\n  </password>\n  <identity user="s.sample"/>\n</configuration>\n`)],
  putty: [place("fs01.ppk", "Backup"), enc(`PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: s.sample\nPublic-Lines: 1\nQUJDREVGRw==\nPrivate-Lines: 2\n${S}\n${S}\nPrivate-MAC: ${S}\n`)],
  oneLine: [place("one.env", "Backup"), enc(`LEVEL=info\nPEM=-----BEGIN RSA PRIVATE KEY-----\\nProc-Type: 4,ENCRYPTED\\n\\n${S}\\n-----END RSA PRIVATE KEY-----\\n\nWHAT="{\\"kind\\":\\"a\\"}"\nCERT: -----BEGIN PRIVATE KEY-----\\n${S}\nAFTER: 1\n`)],
  ini: [place("app.ini", "Backup"), enc(`[db]\nserver=192.0.2.9\npassword = ${S}\n; token: ${S}\nurl=https://u:${S}@example.com/x\nPasswordRequired=yes\nconnectionString=Server=192.0.2.9;Password=${S};\nHost=u:${S}@files.example.com\n${KEY}\nAuthorization: Basic ${S}\nlast=1\n`)],
  yaml: [place("app.yaml", "Backup"), enc(`db:\n  user: s.sample\n  password: |\n    ${S}\n    ${S}\n  port: 5432\ntokens:\n  - ${S}\n  - ${S}\nprivate_key: >-\n  ${S}\nend: true\n`)],
  free: [place("notes.txt", "Backup"), enc(`Password set to ${S}\nThe password is wrong\ncurl -u s.sample:${S} https://example.com\nnet use X: \\\\fs02\\c$ ${S} /user:admin\nmysql -p${S} -u root\nhttps://example.com/?access_token=${S}&x=1\n`)],
  log: [place("service.log", "Backup"), enc(`2026-03-12 23:40:00,120 INFO started\n2026-03-12 23:41:00,120 ERROR failed: password=${S}\n   at line 2\n   token: ${S}\n${KEY}\n2026-03-12 23:42:00,120 INFO ${"long ".repeat(100)}\n2026-03-12 23:43:00,120 WARN ended\n`)],
  dayFirst: [place("days.log", "Backup"), enc("03/04/2026 10:00:00 one\n13/04/2026 10:00:00 two\n14/04/2026 10:00:00 three\n")],
  noYear: [place("old.log", "Backup"), enc("Dec 30 10:00:00 host one\nJan  2 10:00:00 host two\nMar 12 10:00:00 host three\n")],
  letters: [place("letters.txt", "Backup"), new Uint8Array([99, 97, 102, 0xe9, 13, 10, 0x80, 49, 13, 10])],
  tail: [place("tail.log", "Backup"), new Uint8Array([...enc("one\r\ntwo\r\n"), ...new Array(300).fill(0)])],
};
// Free text with a secret in it that no word says is one.
const CANNOT_KNOW = ["keys", "hosts"], COMMANDS = ["transcript", "atera", "simplehelp"];

if (what === "look") {
  const out = { views: {}, secrets: [], found: [], encodings: {}, shapes: [], asked: {}, none: [] };
  for (const [name, [where, bytes]] of Object.entries({ ...FILES, ...OPEN })) {
    const session = R.look(bytes, where), view = session.view({}), json = JSON.stringify(view);
    if (OPEN[name]) out.views[name] = view;
    if (!CANNOT_KNOW.includes(name) && (json.includes(S) || json.includes(btoa(S).replace(/=+$/, "")))) out.secrets.push(name);
    // A search must not say that a secret is there.
    if (!view.text && view.columns.length && session.view({ q: S.slice(0, 9) }).total) out.found.push(name);
    for (const r of view.rows) if (r.cells.length !== view.columns.length || r.cells.some((c) => String(c).length > 300) || r.more.some((m) => !m.label)) out.shapes.push(name);
    if (view.text && session.view({ q: "a" }).text !== view.text) out.shapes.push(name + ": text");
    if (name === "letters" || name === "tail") continue;
    out.encodings[name] = Object.entries(forms(bytes)).filter(([, b]) => JSON.stringify(R.look(b, where).view({})).replace(/\\r\\n/g, "\\n") !== json.replace(/\\r\\n/g, "\\n")).map(([k]) => k);
  }
  const ask = (name, a) => R.look(OPEN[name][1], OPEN[name][0]).view(a), names = (v, i) => v.rows.map((r) => r.cells[i || 0]);
  const c = (name, label) => ask(name, {}).columns.find((x) => x.label === label).id;
  out.asked = {
    search: names(ask("processes", { q: "TEMP\\B" })), words: names(ask("processes", { q: "2026-03-12 23:41" })), hidden: ask("processes", { q: "(hidden)" }).total,
    up: names(ask("processes", { sort: c("processes", "Process ID"), desc: false })), down: names(ask("processes", { sort: c("processes", "Process ID"), desc: true })), version: names(ask("software", { sort: c("software", "Display version"), desc: false })),
    filter: names(ask("connections", { filters: { [c("connections", "State")]: ["Established"] } }), 1), beside: ask("connections", { filters: { [c("connections", "State")]: ["Listen"] } }).filters.find((f) => f.label === "State").options.map((o) => [o.label, o.n]),
    none: ask("connections", { filters: { [c("connections", "State")]: ["Nothing"] } }).total, blankLast: names(ask("connections", { sort: c("connections", "Creation time"), desc: false }), 1),
    page: ask("processes", { offset: 1, limit: 1 }), log: names(ask("log", { q: "AT LINE" }), 1), newest: names(ask("log", { sort: "t", desc: true }), 1).map((x) => x.slice(0, 12)), level: ask("log", { filters: { level: ["Error"] } }).total,
    long: ask("processes", { q: "b.exe" }).rows[0].more.map((m) => [m.label, m.value.length]), one: names(ask("machine", { q: "zone" }), 1), odd: ask("processes", { offset: -5, limit: 1e9, sort: "nothing", filters: null, q: null }).total,
  };
  out.none = [R.look(new Uint8Array(0), {}), R.look(new Uint8Array(100), {}), R.look(new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82]), { name: "a.png" }), R.look(Uint8Array.from({ length: 5000 }, (_, i) => 1 + (i * 7919) % 255), { name: "a.bin" }), R.look(null, {})];
  // Longer than one page can hold: a row for each line, and a key in it is still hidden.
  const long = R.look(enc("a line of words\n".repeat(340000) + KEY + "\npassword = " + S + "\nthe end\n"), { name: "long.txt" });
  out.long = [long.view({}).total, long.view({ q: "THE END" }).rows, long.view({ sort: "n", desc: true, limit: 7 }).rows.map((r) => r.cells[1]), long.view({ q: S }).total];
  const web = R.look(enc(`#Software: Example\n#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(Cookie) sc-status\n2026-03-12 23:40:00 203.0.113.7 GET /a token=${S} session=${S} 200\n#Software: Example\n2026-03-12 23:41:00 203.0.113.8 POST /b - - 500\n`), { name: "u_ex260312.log" }).view({});
  out.web = web;
  out.firewall = R.look(FILES.firewall[1], FILES.firewall[0]).view({ q: "drop" });
  out.pca = [R.look(FILES.pcaLaunch[1], FILES.pcaLaunch[0]).view({}).rows.map((r) => r.cells), R.look(FILES.pcaGeneral[1], FILES.pcaGeneral[0]).view({}).rows.map((r) => r.cells.slice(0, 4))];
  out.rclone = R.look(FILES.rclone[1], FILES.rclone[0]).view({}).text;
  console.log(JSON.stringify(out));
} else if (what === "read") {
  const out = { results: {}, encodings: {}, secrets: [], other: [] };
  for (const [name, [where, bytes]] of Object.entries(FILES)) {
    const result = R.read(bytes, where), json = JSON.stringify(result), s = text(bytes);
    out.results[name] = result;
    // The secret, as it is and in base64, and every key and scrambled name the maker made up.
    const b64 = Buffer.from(S).toString("base64").replace(/=+$/, "");
    const hidden = [S, ID, S.toLowerCase(), b64, ...(s.match(/AAAAC3[A-Za-z0-9]+/g) || []), ...(s.match(/\|1\|[^ ]+/g) || [])].concat(name === "rcloneLocked" ? [s.split("\n")[3]] : []);
    if (hidden.some((h) => json.includes(h))) out.secrets.push(name);
    out.encodings[name] = Object.entries(forms(bytes)).filter(([, b]) => JSON.stringify(R.read(b, where)) !== json).map(([k]) => k);
  }
  const hosts = FILES.hosts[1];
  out.other = [R.read(hosts, place("hosts", "Backup")), R.read(hosts, place("notes.txt", "Backup")), R.read(new Uint8Array(0), FILES.hosts[0]), R.read(hosts, undefined),
    R.read(new TextEncoder().encode("anything else"), place("connections.txt", "Backup")), R.read(new Uint8Array(500), FILES.rclone[0]), R.read(new TextEncoder().encode("<a/>"), place("sitemanager.xml", "Backup"))];
  const noTime = (name) => R.read(FILES[name][1], { ...FILES[name][0], modified: 0 });
  // A crash left zeros in the middle, in front of the next line.
  out.zeros = R.read(utf16(text(FILES.pcaGeneral[1]).replace(/\n(?=.)/, "\n" + "\0".repeat(200)), true), FILES.pcaGeneral[0]);
  out.noTime = [noTime("rclone"), noTime("rdp")].map((r) => !r.events && r.lists.length);
  console.log(JSON.stringify(out));
} else if (what === "damaged") {
  let seed = 7, runs = 0, slowest = 0;
  const random = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0, (seed >>> 8) % n);
  const slow = [], failed = [];
  const run = (name, bytes, where, whole) => {
    const start = Date.now();
    try { const r = OPEN[name.split(" ")[0]] ? null : R.read(bytes, where); if ((whole || !COMMANDS.includes(name)) && JSON.stringify(r || "").includes(S)) failed.push(name + ": secret"); } catch (e) { failed.push(name + ": " + e.message); }
    // A scrambled file can have lost the word that says a secret is one. A file that is only cut short has not.
    try {
      const session = R.look(bytes, where), view = session && session.view({});
      if (view) { session.view({ q: "a", sort: (view.columns[0] || {}).id || "", desc: true }); if (whole && !CANNOT_KNOW.includes(name) && JSON.stringify(view).includes(S)) failed.push(name + ": secret when opened"); }
    } catch (e) { failed.push(name + ": opened: " + e.message); }
    const took = Date.now() - start;
    runs++;
    slowest = Math.max(slowest, took);
    if (took > 5000) slow.push(name);
  };
  const part = +process.argv[4] || 0, of = +process.argv[5] || 1;
  for (const [name, [where, bytes]] of Object.entries({ ...FILES, ...OPEN }).filter((x, i) => i % of === part)) {
    for (let i = 0; i < 40; i++) run(name, bytes.subarray(0, random(bytes.length)), where, true);
    for (let i = 0; i < 40; i++) { const b = bytes.slice(); for (let k = 0; k < 20; k++) b[random(b.length)] = random(256); run(name, b, where); }
    // Lines made to be slow: a piece of the real thing over and over, or one very long line.
    const s = new TextDecoder(bytes[0] === 0xff || !bytes[1] ? "utf-16le" : "utf-8").decode(bytes), line = (s.split(/\r?\n/).find((l) => /\d{4}|=|</.test(l)) || s).slice(0, 200), MB = 1024 ** 2;
    const long = (part) => enc(part.repeat(Math.ceil(MB / part.length)));
    for (const part of [" ", "\n", "[", "] ", "<Server>", "<Server><Host>", ">>>  [", "123456 ", line, line + "\n", line.slice(0, 30) + " ".repeat(3900) + "\n", " - Logged in from ", "123456" + " ".repeat(3990) + "\n", "1.1.1.1 a\n", '"\\', '"', ',"', "{", "[[", '{"a":', "<a b='", "<a ", "password: |\n ", "-----BEGIN PRIVATE KEY-----\n", "a,b\n"]) run(name + " " + JSON.stringify(part.slice(0, 20)), long(part), where);
  }
  console.log(JSON.stringify({ runs, failed, slow, slowest }));
} else if (what === "large") {
  const all = [];
  for (let i = 0; i < 180000; i++) all.push(i % 1000 ? { t: T + i, says: "app.example - Nothing worth keeping, number " + i } : { t: T + i, from: "203.0.113.7:" + (1000 + i / 1000) });
  const bytes = M.anydeskTrace(all), start = Date.now(), r = R.read(bytes, FILES.trace[0]);
  const done = { size: bytes.length, took: Date.now() - start, events: r.events.length, records: r.records, last: r.events[r.events.length - 1] };
  const time = (f) => { const from = Date.now(), v = f(); return [Date.now() - from, v]; };
  const rows = Array.from({ length: 400000 }, (_, i) => `${new Date((T + i) * 1000).toISOString()},program${i % 5000}.exe,user${i % 7},${(i * 37) % 100000},"C:\\Data\\folder${i % 900}\\file ${i}.dat"\n`);
  const [open, table] = time(() => R.look(enc("When,Name,Owner,Size,Path\n" + rows.join("")), { name: "big.csv" }));
  const [first, view] = time(() => table.view({})), [sorted, by] = time(() => table.view({ sort: "c3", desc: true })), [sought, some] = time(() => table.view({ q: "file 399999" }));
  const [openLog, lines] = time(() => R.look(enc(rows.map((x) => x.replace(",", " INFO ")).join("")), { name: "big.log" }));
  done.look = { slowest: Math.max(open, first, sorted, sought, openLog), total: view.total, largest: by.rows[0].cells[3], found: some.total, lines: lines.view({}).total, owners: view.filters.map((f) => [f.label, f.options.length]) };
  console.log(JSON.stringify(done));
}
