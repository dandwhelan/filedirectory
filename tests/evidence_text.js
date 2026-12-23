// Runs docs/evidence/text.js in Node on made-up files and prints what it read, as JSON.
// tests/test_evidence_text.py reads it. Every name, number and address here is made up.
// Usage: node evidence_text.js <repo> read      every kind of file, in several encodings
//        node evidence_text.js <repo> damaged   cut short, scrambled and hostile files: nothing may hang or crash
//        node evidence_text.js <repo> large     a 20 MB AnyDesk log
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
  tvLog: [place("TeamViewer15_Logfile.log", "Program Files\\TeamViewer"), new TextEncoder().encode("2026/03/12 23:40:00.000  4100  4200 S0   punch received a=203.0.113.7:50123\r\n")],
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
};

if (what === "read") {
  const out = { results: {}, encodings: {}, secrets: [], other: [] }, text = (b) => new TextDecoder(b[0] === 0xff ? "utf-16le" : "utf-8").decode(b);
  const utf16 = (s, bom, big) => { const b = Buffer.from((bom ? "\ufeff" : "") + s, "utf16le"); return new Uint8Array(big ? b.swap16() : b); };
  for (const [name, [where, bytes]] of Object.entries(FILES)) {
    const result = R.read(bytes, where), json = JSON.stringify(result), s = text(bytes);
    out.results[name] = result;
    // The secret, as it is and in base64, and every key and scrambled name the maker made up.
    const b64 = Buffer.from(S).toString("base64").replace(/=+$/, "");
    const hidden = [S, ID, S.toLowerCase(), b64, ...(s.match(/AAAAC3[A-Za-z0-9]+/g) || []), ...(s.match(/\|1\|[^ ]+/g) || [])].concat(name === "rcloneLocked" ? [s.split("\n")[3]] : []);
    if (hidden.some((h) => json.includes(h))) out.secrets.push(name);
    const unix = s.replace(/\r\n/g, "\n"), enc = new TextEncoder();
    const forms = { unix: enc.encode(unix), windows: enc.encode(unix.replace(/\n/g, "\r\n")), mark: enc.encode("\ufeff" + s), utf16: utf16(s, true), utf16big: utf16(s, true, true), utf16bare: utf16(s, false), utf16bigBare: utf16(s, false, true) };
    out.encodings[name] = Object.entries(forms).filter(([, b]) => JSON.stringify(R.read(b, where)) !== json).map(([k]) => k);
  }
  const hosts = FILES.hosts[1];
  out.other = [R.read(hosts, place("hosts", "Backup")), R.read(hosts, place("notes.txt", "Backup")), R.read(new Uint8Array(0), FILES.hosts[0]), R.read(hosts, undefined),
    R.read(new TextEncoder().encode("anything else"), place("connections.txt", "Backup")), R.read(new Uint8Array(500), FILES.rclone[0]), R.read(new TextEncoder().encode("<a/>"), place("sitemanager.xml", "Backup"))];
  const noTime = (name) => R.read(FILES[name][1], { ...FILES[name][0], modified: 0 });
  out.noTime = [noTime("rclone"), noTime("rdp")].map((r) => !r.events && r.lists.length);
  console.log(JSON.stringify(out));
} else if (what === "damaged") {
  let seed = 7, runs = 0, slowest = 0;
  const random = (n) => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0, (seed >>> 8) % n);
  const slow = [], failed = [];
  const run = (name, bytes, where) => {
    const start = Date.now();
    try { const r = R.read(bytes, where); if (JSON.stringify(r || "").includes(S)) failed.push(name + ": secret"); } catch (e) { failed.push(name + ": " + e.message); }
    const took = Date.now() - start;
    runs++;
    slowest = Math.max(slowest, took);
    if (took > 5000) slow.push(name);
  };
  for (const [name, [where, bytes]] of Object.entries(FILES)) {
    for (let i = 0; i < 60; i++) run(name, bytes.subarray(0, random(bytes.length)), where);
    for (let i = 0; i < 60; i++) { const b = bytes.slice(); for (let k = 0; k < 20; k++) b[random(b.length)] = random(256); run(name, b, where); }
    // Lines made to be slow: a piece of the real thing over and over, or one very long line.
    const s = new TextDecoder(bytes[0] === 0xff ? "utf-16le" : "utf-8").decode(bytes), line = (s.split(/\r?\n/).find((l) => /\d{4}|=|</.test(l)) || s).slice(0, 200), MB = 2 * 1024 ** 2, enc = new TextEncoder();
    const long = (part) => enc.encode(part.repeat(Math.ceil(MB / part.length)));
    for (const part of [" ", "\n", "[", "] ", "<Server>", "<Server><Host>", ">>>  [", "123456 ", line, line + "\n", line.slice(0, 30) + " ".repeat(3900) + "\n", " - Logged in from ", "123456" + " ".repeat(3990) + "\n", "1.1.1.1 a\n", '"\\']) run(name + " " + JSON.stringify(part.slice(0, 20)), long(part), where);
  }
  console.log(JSON.stringify({ runs, failed, slow, slowest }));
} else if (what === "large") {
  const all = [];
  for (let i = 0; i < 180000; i++) all.push(i % 1000 ? { t: T + i, says: "app.example - Nothing worth keeping, number " + i } : { t: T + i, from: "203.0.113.7:" + (1000 + i / 1000) });
  const bytes = M.anydeskTrace(all), start = Date.now(), r = R.read(bytes, FILES.trace[0]);
  console.log(JSON.stringify({ size: bytes.length, took: Date.now() - start, events: r.events.length, records: r.records, last: r.events[r.events.length - 1] }));
}
