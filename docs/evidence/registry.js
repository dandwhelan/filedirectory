// Reads Windows registry hives: SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat and Amcache.hve.
//
// A hive is a 4,096-byte header ("regf"), then bins ("hbin") of cells. A cell starts with its size, which is
// negative while the cell is in use. A key is an "nk" cell: its name, when it was last written, a list of its
// subkeys ("lf", "lh" or "li", or "ri" for a list of those) and a list of its values ("vk"). A value's data is
// in the "vk" itself when it is four bytes or fewer, in a cell of its own, or in pieces of 16,344 bytes
// ("db") when it is larger than one piece.
//
// Only the keys named below are opened, so a large hive reads quickly. What is taken from each hive is in the
// tables and the short functions after `parse`: to read more, add a row to a table or a function to a hive's
// list in HIVES. Password hashes are never read: of an account, only the F value (times and counts) is opened.
(function (root) {
  "use strict";
  function reader() {
    const BASE = 4096, NONE = 0xffffffff, PIECE = 16344;
    const SZ = 1, EXPAND_SZ = 2, BINARY = 3, DWORD = 4, DWORD_BE = 5, MULTI_SZ = 7, QWORD = 11;
    // Nothing is followed further than this, however long a damaged hive says it is.
    const MOST = { cells: 1e7, subkeys: 200000, values: 20000, data: 16 * 1024 ** 2, copied: 256 * 1024 ** 2,
      services: 5000, devices: 2000, keys: 5000, programs: 50000, entries: 5000, rows: 200, events: 200000 };
    const utf16 = new TextDecoder("utf-16le", { ignoreBOM: true });
    const u16 = (b, o) => b[o] | (b[o + 1] << 8);
    const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
    const sane = (s) => s > 315532800 && s < 4102444800; // 1980 to 2100
    // A FILETIME as Unix seconds, or 0 when it is not a believable time.
    const fileTime = (b, o) => { const s = Math.floor((u32(b, o + 4) * 4294967296 + u32(b, o)) / 1e7) - 11644473600; return sane(s) ? s : 0; };
    const stamp = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
    const wide = (b, from, to) => utf16.decode(b.subarray(from, from + ((to - from) & ~1)));
    const upTo = (s) => { const end = s.indexOf("\0"); return end < 0 ? s : s.slice(0, end); };
    const thousands = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");

    // ---- the format
    // Opens a hive: null when the bytes are not one. Nothing is read until a key is asked for.
    function parse(b) {
      const n = b.length;
      if (n < 4 || u32(b, 0) !== 0x66676572) return null; // "regf"
      if (n < BASE + 40) throw new Error("This registry hive is cut short: nothing after its first block is there.");
      const dv = new DataView(b.buffer, b.byteOffset, n);
      const minor = u32(b, 0x18), size = u32(b, 0x28);
      let cells = 0, copied = 0, at = 0, len = 0;

      // Opens the cell at an offset: `at` is where its contents start and `len` how long they are.
      function cell(off) {
        if (off === NONE || off < 32 || (off & 7)) return false;
        const p = BASE + off;
        if (p + 8 > n || ++cells > MOST.cells) return false;
        const sized = dv.getInt32(p, true);
        if (sized > -8) return false; // free, or too small to be a cell
        at = p + 4; len = -sized - 4;
        return at + len <= n;
      }
      const latin = (from, count) => String.fromCharCode.apply(null, b.subarray(from, from + count));

      function key(off, parent) {
        if (!cell(off) || len < 0x4c || u16(b, at) !== 0x6b6e) return null; // "nk"
        const count = u16(b, at + 0x48), from = at + 0x4c;
        if (count > len - 0x4c) return null;
        // A name with only Latin-1 letters is kept one byte a letter, and flagged.
        const name = u16(b, at + 2) & 0x20 ? latin(from, count) : wide(b, from, from + count);
        return { name, path: parent ? parent + "\\" + name : parent === null ? "" : name, t: fileTime(b, at + 4),
          subkeys: u32(b, at + 0x14), list: u32(b, at + 0x1c), count: u32(b, at + 0x24), values: u32(b, at + 0x28) };
      }

      // Calls fn with the offset of each subkey, and the hash of its name where the list keeps one (else -1),
      // until fn returns true.
      const LF = 0x666c, LH = 0x686c, LI = 0x696c, RI = 0x6972;
      function each(k, fn, most) {
        if (!k || !k.subkeys || !cell(k.list)) return;
        let seen = 0;
        const leaf = (from, sig, count) => {
          const step = sig === LI ? 4 : 8;
          for (let i = 0; i < count && seen < most; i++, seen++) if (fn(u32(b, from + i * step), sig === LH ? u32(b, from + i * step + 4) : -1)) return true;
          return false;
        };
        const fits = (sig) => Math.min(u16(b, at + 2), Math.floor((len - 4) / (sig === LI ? 4 : 8)));
        const sig = u16(b, at);
        if (sig === LF || sig === LH || sig === LI) leaf(at + 4, sig, fits(sig));
        if (sig !== RI) return;
        const from = at + 4, lists = Math.min(u16(b, at + 2), (len - 4) >> 2);
        for (let i = 0; i < lists && seen < most; i++) {
          if (!cell(u32(b, from + i * 4))) continue;
          const inner = u16(b, at);
          if ((inner === LF || inner === LH || inner === LI) && leaf(at + 4, inner, fits(inner))) return;
        }
      }
      function subkeys(k, most) {
        const out = [];
        each(k, (off) => { const kid = key(off, k.path); if (kid) out.push(kid); }, most || MOST.subkeys);
        return out;
      }
      function child(k, name) {
        const want = name.toLowerCase(), plain = /^[\x20-\x7e]*$/.test(name);
        let hash = 0, found = null;
        // The hash Windows keeps beside each name: 37 times the hash so far, plus the letter in capitals.
        for (let i = 0; plain && i < name.length; i++) { const c = name.charCodeAt(i); hash = (Math.imul(hash, 37) + (c > 96 && c < 123 ? c - 32 : c)) >>> 0; }
        each(k, (off, hashed) => {
          if (plain && hashed >= 0 && hashed !== hash) return false;
          const kid = key(off, k.path);
          if (!kid || kid.name.toLowerCase() !== want) return false;
          found = kid;
          return true;
        }, MOST.subkeys);
        return found;
      }

      const NOTHING = new Map();
      // A key's values by name in small letters, in the order the key lists them. The data is read when asked for.
      function values(k) {
        if (!k || !k.count || !cell(k.values)) return NOTHING;
        const out = new Map(), from = at, count = Math.min(k.count, len >> 2, MOST.values);
        for (let i = 0; i < count; i++) {
          if (!cell(u32(b, from + i * 4)) || len < 0x14 || u16(b, at) !== 0x6b76) continue; // "vk"
          const named = u16(b, at + 2), sized = u32(b, at + 4);
          if (named > len - 0x14) continue;
          const name = u16(b, at + 0x10) & 1 ? latin(at + 0x14, named) : wide(b, at + 0x14, at + 0x14 + named);
          out.set(name.toLowerCase(), { name, type: u32(b, at + 12), size: sized & 0x7fffffff, held: sized >= 0x80000000, data: u32(b, at + 8), at: at + 8 });
        }
        return out;
      }
      function data(v) {
        if (!v) return null;
        if (v.held) return b.subarray(v.at, v.at + Math.min(v.size, 4));
        if (!v.size) return b.subarray(0, 0);
        if (!cell(v.data)) return null;
        if (v.size > PIECE && minor > 3 && len >= 8 && u16(b, at) === 0x6264) { // "db": in pieces
          const pieces = u16(b, at + 2);
          if (!cell(u32(b, at + 4))) return null;
          const from = at, count = Math.min(pieces, len >> 2), whole = Math.min(v.size, MOST.data, count * PIECE);
          if ((copied += whole) > MOST.copied) return null;
          const out = new Uint8Array(whole);
          let o = 0;
          for (let i = 0; i < count && o < whole; i++) {
            if (!cell(u32(b, from + i * 4))) break;
            const take = Math.min(PIECE, len, whole - o);
            out.set(b.subarray(at, at + take), o);
            o += take;
          }
          return o < whole ? out.subarray(0, o) : out;
        }
        return b.subarray(at, at + Math.min(v.size, len, MOST.data));
      }
      const str = (v) => { const d = v && (v.type === SZ || v.type === EXPAND_SZ || v.type === MULTI_SZ) ? data(v) : null; return d ? upTo(wide(d, 0, d.length)) : ""; };
      const strings = (v) => { const d = v && (v.type === MULTI_SZ || v.type === BINARY || v.type === SZ) ? data(v) : null; return d ? wide(d, 0, d.length).split("\0").filter(Boolean) : []; };
      function num(v) {
        const d = v && (v.type === DWORD || v.type === DWORD_BE || v.type === QWORD) ? data(v) : null;
        if (!d || d.length < 4) return null;
        if (v.type === DWORD_BE) return ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
        return v.type === QWORD && d.length >= 8 ? u32(d, 4) * 4294967296 + u32(d, 0) : u32(d, 0);
      }

      // How many keys the hive holds, counted bin by bin without following anything.
      function count() {
        const end = Math.min(n, BASE + size);
        let keys = 0, p = BASE;
        while (p + 40 <= end) {
          const sized = u32(b, p + 8), whole = u32(b, p) === 0x6e696268 && sized >= BASE && !(sized & 4095); // "hbin"
          const stop = Math.min(end, p + (whole ? sized : BASE));
          for (let c = p + 32; whole && c + 8 <= stop;) {
            const s = dv.getInt32(c, true), l = s < 0 ? -s : s;
            if (l < 8 || (l & 7)) break;
            if (s < 0 && b[c + 4] === 0x6e && b[c + 5] === 0x6b) keys++;
            c += l;
          }
          p = stop;
        }
        return keys;
      }

      const top = key(u32(b, 0x24), null);
      const find = (path, from) => { let k = from || top; for (const part of path.split("\\")) if (part && k) k = child(k, part); return k; };
      return { root: top, key: find, child: (k, name) => k ? child(k, name) : null, subkeys, values, data, str, strings, num, count,
        text: (vals, name) => str(vals.get(name.toLowerCase())), int: (vals, name) => num(vals.get(name.toLowerCase())),
        raw: (vals, name) => data(vals.get(name.toLowerCase())) || null,
        log: u32(b, 0x1c) !== 0, dirty: u32(b, 4) !== u32(b, 8), short: BASE + size > n, tired: () => cells > MOST.cells };
    }

    // ---- small readers shared by the tables
    // The program in a command line, without its arguments: "C:\a b\c.exe" -k x, or C:\a b\c.exe -k x.
    function program(command) {
      const c = command.trim();
      if (c[0] === '"') { const end = c.indexOf('"', 1); return end > 0 ? c.slice(1, end) : c.slice(1); }
      const found = /^(.+?\.(?:exe|com|bat|cmd|scr|pif|dll|sys|cpl|msi|ps1|vbs|vbe|js|jse|wsf|hta))(?=[\s,]|$)/i.exec(c);
      return found ? found[1] : c.split(/\s+/)[0];
    }
    const rot13 = (s) => s.replace(/[a-z]/gi, (ch) => String.fromCharCode(ch.charCodeAt(0) + (ch.toLowerCase() < "n" ? 13 : -13)));
    const span = (ms) => { const s = Math.round(ms / 1000); return s < 60 ? s + " s" : s < 3600 ? Math.floor(s / 60) + " min " + (s % 60) + " s" : Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min"; };
    // A SYSTEMTIME: year, month, day of the week, day, hour, minute, second, each two bytes. It has no time zone.
    function systemTime(d) {
      if (!d || d.length < 14) return 0;
      const [y, mo, , day, h, mi, s] = [0, 2, 4, 6, 8, 10, 12].map((o) => u16(d, o));
      if (mo < 1 || mo > 12 || day < 1 || day > 31 || h > 23 || mi > 59 || s > 59) return 0;
      const t = Date.UTC(y, mo - 1, day, h, mi, s) / 1000;
      return sane(t) ? t : 0;
    }
    // "03/12/2026 23:40:00", as Amcache writes a date: month first.
    function usDate(text) {
      const m = /^(\d\d)\/(\d\d)\/(\d{4}) (\d\d):(\d\d):(\d\d)$/.exec(text || "");
      const t = m ? Date.UTC(+m[3], +m[1] - 1, +m[2], +m[4], +m[5], +m[6]) / 1000 : 0;
      return sane(t) ? t : 0;
    }
    // Windows writes some folders as a number in UserAssist. The usual ones, as a path people know.
    const FOLDERS = {
      "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "%SystemRoot%\\System32", "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "%SystemRoot%\\SysWOW64",
      "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "%SystemRoot%", "{6D809377-6AF0-444B-8957-A3773F02200E}": "%ProgramFiles%",
      "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": "%ProgramFiles%", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "%ProgramFiles(x86)%",
      "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}": "%ProgramData%", "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
      "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": "%USERPROFILE%", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "%USERPROFILE%\\Desktop",
      "{374DE290-123F-4565-9164-39C4925E467B}": "%USERPROFILE%\\Downloads", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": "%USERPROFILE%\\Documents",
      "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": "%USERPROFILE%\\AppData\\Local", "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": "%USERPROFILE%\\AppData\\Roaming",
      "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
      "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
      "{DFDF76A2-C82A-4D63-906A-5644AC457385}": "%PUBLIC%", "{C4AA340D-F20F-4863-AFEF-F87EF2E6BA25}": "%PUBLIC%\\Desktop",
    };
    const folders = (name) => name.replace(/^\{[0-9A-F-]{36}\}(?=\\)/i, (id) => FOLDERS[id.toUpperCase()] || id);

    // ---- SYSTEM
    // Most of SYSTEM is under a control set, and Select\Current says which one the machine last ran with.
    function controlSet(x) {
      const h = x.h, select = h.key("Select"), current = h.int(h.values(select), "Current");
      const said = current ? "ControlSet" + String(current).padStart(3, "0") : "";
      x.ccs = said && h.key(said) ? said : ["ControlSet001", "ControlSet002", "ControlSet003"].find((name) => h.key(name)) || "";
      if (x.ccs && x.ccs === said) x.fact("Current control set", said, x.from(select, "Current"));
      else if (x.ccs) x.note(`The hive does not say which control set is the current one, so ${x.ccs} was read.`);
    }

    const offset = (bias) => "UTC" + (bias > 0 ? "-" : "+") + String(Math.floor(Math.abs(bias) / 60)).padStart(2, "0") + ":" + String(Math.abs(bias) % 60).padStart(2, "0");
    const CURRENT = "Microsoft\\Windows NT\\CurrentVersion";
    // One fact a row: its label, its key (CCS is the current control set), what to say of the key's values,
    // and the value to name as where it was read. A row that says "" is left out.
    const FACTS = {
      SYSTEM: [
        ["Computer name", "CCS\\Control\\ComputerName\\ComputerName", (h, v) => h.text(v, "ComputerName"), "ComputerName"],
        ["Time zone", "CCS\\Control\\TimeZoneInformation", (h, v) => {
          const key = h.text(v, "TimeZoneKeyName") || h.text(v, "StandardName"), name = key[0] === "@" ? "" : key;
          const bias = h.int(v, "Bias"), active = h.int(v, "ActiveTimeBias"); // minutes to add to local time to get UTC
          const usual = bias === null ? "" : offset(bias | 0), now = active === null || active === bias ? "" : offset(active | 0) + " with daylight saving, in use when the machine last ran";
          return [name, [usual, now].filter(Boolean).join("; ")].filter(Boolean).join(", ");
        }, "TimeZoneKeyName"],
        ["Last shut down", "CCS\\Control\\Windows", (h, v) => { const d = h.raw(v, "ShutdownTime"), t = d && d.length >= 8 ? fileTime(d, 0) : 0; return t ? stamp(t) : ""; }, "ShutdownTime"],
        ["Remote Desktop", "CCS\\Control\\Terminal Server", (h, v, x) => {
          const off = h.int(v, "fDenyTSConnections"), port = h.int(h.values(h.key(x.ccs + "\\Control\\Terminal Server\\WinStations\\RDP-Tcp")), "PortNumber");
          if (off === null) return "";
          const odd = port && port !== 3389 ? " (the usual is 3389)" : "";
          return off ? "Off" + (odd ? `, with its port set to ${port}${odd}` : "") : "On" + (port ? `, port ${port}${odd}` : "");
        }, "fDenyTSConnections"],
        ["Windows Firewall", "CCS\\Services\\SharedAccess\\Parameters\\FirewallPolicy", (h, v, x, k) =>
          [["DomainProfile", "Domain"], ["StandardProfile", "Private"], ["PublicProfile", "Public"]].map(([name, word]) => {
            const on = h.int(h.values(h.child(k, name)), "EnableFirewall");
            return on === null ? "" : word + ": " + (on ? "on" : "off");
          }).filter(Boolean).join(", "), ""],
      ],
      SOFTWARE: [
        ["Windows", CURRENT, (h, v) => {
          const name = h.text(v, "ProductName"), build = +h.text(v, "CurrentBuildNumber") || +h.text(v, "CurrentBuild") || 0;
          // Windows 11 still calls itself Windows 10 here: the build number is what tells them apart.
          return build >= 22000 && /^Windows 10\b/.test(name) ? name.replace("Windows 10", "Windows 11") + ` (the hive says "${name}", as Windows 11 does)` : name;
        }, "ProductName"],
        ["Windows version", CURRENT, (h, v) => h.text(v, "DisplayVersion") || h.text(v, "ReleaseId") || [h.text(v, "CurrentVersion"), h.text(v, "CSDVersion")].filter(Boolean).join(" "), "DisplayVersion"],
        ["Windows build", CURRENT, (h, v) => { const build = h.text(v, "CurrentBuildNumber") || h.text(v, "CurrentBuild"), patch = h.int(v, "UBR"); return build + (build && patch ? "." + patch : ""); }, "CurrentBuildNumber"],
        ["Windows installed", CURRENT, (h, v) => { const t = h.int(v, "InstallDate"); return t && sane(t) ? stamp(t) : ""; }, "InstallDate"],
        ["Registered owner", CURRENT, (h, v) => h.text(v, "RegisteredOwner"), "RegisteredOwner"],
      ],
    };
    function facts(x) {
      for (const [label, place, say, value] of FACTS[x.hive] || []) {
        if (place.startsWith("CCS") && !x.ccs) continue;
        const k = x.h.key(place.replace(/^CCS/, x.ccs));
        const said = k ? say(x.h, x.h.values(k), x, k) : "";
        if (said) x.fact(label, said, x.from(k, value));
      }
    }

    const STARTS = ["at boot, by the boot loader", "at boot, by Windows", "by itself when Windows starts", "when it is asked for", "never: it is turned off"];
    function services(x) {
      const h = x.h;
      for (const k of x.some(h.key(x.ccs + "\\Services"), MOST.services, "services")) {
        const v = h.values(k), image = h.text(v, "ImagePath");
        if (!image) continue;
        const type = h.int(v, "Type") || 0, start = h.int(v, "Start"), account = h.text(v, "ObjectName"), shown = h.text(v, "DisplayName");
        const dll = h.text(h.values(h.child(k, "Parameters")), "ServiceDll"), driver = (type & 0xf) && !(type & 0x130);
        const said = [k.name + (shown && shown[0] !== "@" && shown !== k.name ? ` (${shown})` : "") + ": starts " + (STARTS[start] || "in a way that is not known"),
          account && "runs as " + account, dll && "loads " + dll].filter(Boolean).join(", ");
        x.event({ t: k.t, kind: "service", what: driver ? "Driver set up or changed" : "Service set up or changed", who: account, path: program(image), command: image,
          detail: said + ". The time is when its key last changed", from: x.from(k) });
      }
    }

    // A USB drive is Enum\USBSTOR\<what it is>\<its serial number>. Windows 8 and later keep three times with it.
    const USB_TIMES = [["0064", "USB drive first plugged in"], ["0066", "USB drive last plugged in"], ["0067", "USB drive last unplugged"]];
    function usb(x) {
      const h = x.h;
      for (const sort of x.some(h.key(x.ccs + "\\Enum\\USBSTOR"), MOST.devices, "kinds of USB drive")) {
        const part = (tag) => { const m = new RegExp("(?:^|&)" + tag + "_([^&]*)", "i").exec(sort.name); return m ? m[1].replace(/_/g, " ").trim() : ""; };
        const vendor = part("Ven"), product = part("Prod"), version = part("Rev");
        for (const device of h.subkeys(sort, 200)) {
          // A serial number whose second letter is "&" was made up by Windows: the drive has none of its own.
          const serial = device.name.replace(/&\d+$/, ""), own = device.name[1] !== "&";
          const name = [vendor, product].filter(Boolean).join(" ") || h.text(h.values(device), "FriendlyName") || sort.name;
          const said = name + (version ? ", version " + version : "") + ", serial number " + serial + (own ? "" : " (made up by Windows: the drive has none of its own)");
          const times = h.child(h.child(device, "Properties"), "{83da6326-97a6-4088-9453-a1923f573b29}");
          let found = 0;
          for (const [id, what] of USB_TIMES) {
            // Windows 7 has the same numbers written longer, with the time one key further down.
            const k = h.child(times, id) || h.child(h.child(times, "0000" + id), "00000000"), v = h.values(k);
            const d = h.raw(v, "") || h.raw(v, "Data"), t = d && d.length >= 8 ? fileTime(d, 0) : 0;
            if (!t) continue;
            found++;
            x.event({ t, kind: "usb", what, detail: said, from: x.from(k), vendor, product, serial });
          }
          if (!found) x.event({ t: device.t, kind: "usb", what: "USB drive's record last changed", detail: said + ". Its plug-in times are not in the hive, so this is when its key last changed", from: x.from(device), vendor, product, serial });
        }
      }
    }

    // BAM keeps, for each account, the last time each program ran. The first eight bytes of a value are that time.
    function bam(x) {
      const h = x.h;
      let kept = 0;
      for (const place of ["\\Services\\bam\\State\\UserSettings", "\\Services\\bam\\UserSettings"]) {
        for (const account of h.subkeys(h.key(x.ccs + place), 500)) {
          for (const v of h.values(account).values()) {
            if (v.type !== BINARY || v.size < 8 || kept >= MOST.programs) continue;
            const d = h.data(v), t = d && d.length >= 8 ? fileTime(d, 0) : 0;
            if (t) kept += x.program({ path: v.name, by: "bam", who: account.name, last: t, from: x.from(account) });
          }
        }
      }
    }

    // ShimCache is one value listing files Windows looked at for compatibility, newest first, each with the
    // time the file itself was last changed. Being listed does not show a file ran. Windows writes the list
    // out when it shuts down.
    function shimCache(x) {
      const h = x.h, k = h.key(x.ccs + "\\Control\\Session Manager\\AppCompatCache"), d = h.raw(h.values(k), "AppCompatCache");
      if (!d || d.length < 52) return;
      const tag = (o) => o + 4 <= d.length ? String.fromCharCode(d[o], d[o + 1], d[o + 2], d[o + 3]) : "";
      // Windows 10 and 11 start with the length of the header (48 or 52); Windows 8 has 128 bytes before the first entry.
      const first = u32(d, 0), eight = first === 128 && (tag(128) === "10ts" || tag(128) === "00ts");
      if (!eight && !(first >= 48 && first < 128 && tag(first) === "10ts")) {
        // Windows XP, Vista and 7 start theirs with a number of their own.
        const old = [0xdeadbeef, 0xbadc0ffe, 0xbadc0fee].includes(first);
        x.note(`The list of files Windows checked for compatibility (ShimCache) is in a layout ${old ? "from before Windows 8" : "that is not known"}, which is not read.`);
        return;
      }
      const found = [];
      for (let p = eight ? 128 : first; p + 14 <= d.length && found.length < MOST.entries;) {
        if (tag(p) !== "10ts" && tag(p) !== "00ts") break;
        const next = p + 12 + u32(d, p + 8), named = u16(d, p + 12);
        let q = p + 14 + named;
        if (next > d.length || q > next) break;
        const path = wide(d, p + 14, q).replace(/^\\\?\?\\/, "");
        if (eight && q + 2 <= next) q += 2 + u16(d, q) + 8; // the name of its package, then two sets of flags
        found.push([path, q + 8 <= next ? fileTime(d, q) : 0]);
        p = next;
      }
      found.forEach(([path, changed], i) => {
        if (!path || path.includes("\t")) return; // a Store app, which is listed by its package and not as a file
        const said = [{ label: "Place in the list", value: `${i + 1} of ${found.length}, newest first` }];
        if (changed) said.unshift({ label: "File last changed", value: stamp(changed) });
        x.program({ path, by: "shimcache", facts: said, from: x.from(k, "AppCompatCache"), modified: changed });
      });
    }

    // ---- SOFTWARE, and the same keys under Software in an account's own hive
    function profiles(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key(CURRENT + "\\ProfileList"), MOST.keys)) {
        const folder = h.text(h.values(k), "ProfileImagePath"), name = folder.split("\\").pop();
        if (!folder || !/^S-1-(?:5-21|12-1)-/i.test(k.name)) continue; // Windows' own three accounts are left out
        x.fact("Account", `${name}: ${k.name}, folder ${folder}`, x.from(k, "ProfileImagePath"));
        x.out.accounts.push({ sid: k.name.toUpperCase(), name: "", folder: name });
      }
    }

    const RUN = "Microsoft\\Windows\\CurrentVersion\\";
    const AUTOSTART = [[RUN + "Run", "Set to start at every sign-in"], [RUN + "RunOnce", "Set to start once, at the next sign-in"], [RUN + "Policies\\Explorer\\Run", "Set to start at every sign-in"]];
    const BOTH = ["", "WOW6432Node\\"]; // 32-bit programs on 64-bit Windows have their own copy of some keys
    function autostarts(x) {
      const h = x.h;
      for (const [place, what] of AUTOSTART) for (const wow of BOTH) {
        const k = h.key(x.soft + wow + place);
        for (const v of h.values(k).values()) {
          const command = h.str(v);
          if (command) x.event({ t: k.t, kind: "autostart", what, who: x.who, path: program(command), command,
            detail: `Named "${v.name}". The time is when the ${k.name} key last changed, shared by every entry in it`, from: x.from(k, v.name) });
        }
      }
    }
    // Winlogon starts Userinit at sign-in, and then the Shell. Anything but the usual two is worth a look.
    const USUAL = { Shell: /^explorer\.exe$/i, Userinit: /^(?:(?:[a-z]:\\windows|%systemroot%|%windir%)\\system32\\)?userinit\.exe$/i };
    function winlogon(x) {
      const h = x.h, k = h.key(x.soft + CURRENT + "\\Winlogon"), v = h.values(k);
      for (const name of ["Shell", "Userinit"]) {
        const set = h.text(v, name), odd = set.split(",").map((s) => s.trim()).filter((s) => s && !USUAL[name].test(s));
        if (odd.length) x.event({ t: k.t, kind: "autostart", what: name === "Shell" ? "Windows shell changed from the usual" : "Sign-in program changed from the usual", who: x.who,
          path: program(odd[0]), command: set, detail: `Winlogon ${name} is usually ${name === "Shell" ? "explorer.exe" : "userinit.exe"} alone. The time is when the Winlogon key last changed, shared by every value in it`, from: x.from(k, name) });
      }
    }
    function debuggers(x) {
      const h = x.h;
      for (const wow of BOTH) for (const k of h.subkeys(h.key(wow + CURRENT + "\\Image File Execution Options"), MOST.keys)) {
        const command = h.text(h.values(k), "Debugger");
        if (command) x.event({ t: k.t, kind: "autostart", what: "Set to start in place of another program", path: program(command), command,
          detail: `Starts whenever ${k.name} is started (its Debugger). The time is when the ${k.name} key last changed`, from: x.from(k, "Debugger") });
      }
    }
    function installed(x) {
      const h = x.h;
      for (const wow of BOTH) for (const k of x.some(h.key(x.soft + wow + RUN + "Uninstall"), MOST.keys, "installed programs")) {
        const v = h.values(k), name = h.text(v, "DisplayName"), version = h.text(v, "DisplayVersion"), maker = h.text(v, "Publisher"), day = /^(\d{4})(\d\d)(\d\d)$/.exec(h.text(v, "InstallDate"));
        if (!name) continue;
        const said = [name + (version && !name.includes(version) ? " " + version : ""), maker && "by " + maker, day && `install date ${day[1]}-${day[2]}-${day[3]}`].filter(Boolean).join(", ");
        x.event({ t: k.t, kind: "installed", what: "Program installed or updated", who: x.who, path: h.text(v, "InstallLocation"), detail: said + ". The time is when its uninstall key last changed", from: x.from(k) });
      }
    }

    const DEFENDER = ["Microsoft\\Windows Defender", "Policies\\Microsoft\\Windows Defender"];
    const EXCLUDED = [["Paths", "File or folder left out of virus scans"], ["Extensions", "File type left out of virus scans"], ["Processes", "Program left out of virus scans"]];
    const TURNED_OFF = [["", "DisableAntiSpyware", "Windows Defender turned off"], ["", "DisableAntiVirus", "Windows Defender turned off"],
      ["\\Real-Time Protection", "DisableRealtimeMonitoring", "Defender's real-time protection turned off"],
      ["\\Real-Time Protection", "DisableBehaviorMonitoring", "Defender's watching of what programs do turned off"],
      ["\\Real-Time Protection", "DisableOnAccessProtection", "Defender's checking of files as they are opened turned off"],
      ["\\Real-Time Protection", "DisableScanOnRealtimeEnable", "Defender's checking of running programs turned off"],
      ["\\Real-Time Protection", "DisableIOAVProtection", "Defender's checking of downloads turned off"]];
    function defender(x) {
      const h = x.h;
      for (const base of DEFENDER) {
        const how = base.startsWith("Policies") ? ", set as a policy" : "";
        for (const [list, what] of EXCLUDED) {
          const k = h.key(base + "\\Exclusions\\" + list);
          for (const v of h.values(k).values()) if (v.name) x.event({ t: k.t, kind: "defender-exclusion", what, path: list === "Extensions" ? "" : v.name,
            detail: `${v.name}${how}. The time is when this list last changed, shared by every entry in it`, from: x.from(k, v.name) });
        }
        for (const [under, value, what] of TURNED_OFF) {
          const k = h.key(base + under);
          if (h.int(h.values(k), value)) x.event({ t: k.t, kind: "defender-off", what, detail: `${value} is set${how}. The time is when its key last changed, shared by every value in it`, from: x.from(k, value) });
        }
      }
    }

    // Each network the machine joined, with the first and last time. The times are written as the machine's
    // clock showed them, with no time zone, so they are marked `local` and are not UTC.
    const NETWORKS = { 6: "wired", 23: "VPN", 71: "wireless", 243: "mobile" }, TRUST = ["public", "private", "domain"];
    function networks(x) {
      const h = x.h, base = CURRENT + "\\NetworkList", gateway = new Map();
      for (const sort of ["Unmanaged", "Managed"]) for (const k of h.subkeys(h.key(base + "\\Signatures\\" + sort), MOST.keys)) {
        const v = h.values(k), mac = h.raw(v, "DefaultGatewayMac");
        if (mac && mac.length === 6) gateway.set(h.text(v, "ProfileGuid").toLowerCase(), Array.from(mac, (c) => c.toString(16).toUpperCase().padStart(2, "0")).join("-"));
      }
      for (const k of h.subkeys(h.key(base + "\\Profiles"), MOST.keys)) {
        const v = h.values(k), name = h.text(v, "ProfileName") || h.text(v, "Description"), mac = gateway.get(k.name.toLowerCase());
        const sort = [NETWORKS[h.int(v, "NameType")], TRUST[h.int(v, "Category")]].filter(Boolean).join(", ");
        const said = name + (sort ? ` (${sort})` : "") + (mac ? ", router " + mac : "") + ". The time is the machine's own clock time, not UTC";
        for (const [value, what] of [["DateCreated", "Network first joined"], ["DateLastConnected", "Network last joined"]]) {
          const t = name ? systemTime(h.raw(v, value)) : 0;
          if (t) x.event({ t, kind: "network", what, detail: said, from: x.from(k, value), local: true });
        }
      }
    }

    // ---- an account's own hive: NTUSER.DAT
    // UserAssist counts the programs and shortcuts an account started from the desktop, Start menu or Explorer.
    // Names are written in ROT13. From Windows 7 a value is 72 bytes: runs at 4, focus count at 8, focus time at 12, last run at 60.
    function userAssist(x) {
      const h = x.h;
      let kept = 0;
      for (const id of h.subkeys(h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"), 50)) {
        const k = h.child(id, "Count"), shortcuts = id.name.toUpperCase() === "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}";
        for (const v of h.values(k).values()) {
          const name = rot13(v.name), d = v.type === BINARY && v.size >= 72 && !/^UEME_/.test(name) && kept < MOST.programs ? h.data(v) : null;
          if (!d || d.length < 72) continue;
          const count = u32(d, 4), focus = u32(d, 8), front = u32(d, 12), last = fileTime(d, 60), path = folders(name), said = [];
          if (!count && !front && !last) continue;
          if (front) said.push({ label: "Time in front", value: span(front) });
          if (focus) said.push({ label: "Times brought to the front", value: String(focus) });
          if (shortcuts) said.push({ label: "Started from", value: "a shortcut" });
          if (path !== name) said.push({ label: "Written in the hive as", value: name });
          kept += x.program({ path, by: "userassist", who: x.who, last, count, facts: said, from: x.from(k, v.name) });
        }
      }
    }
    function rdpOut(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key("Software\\Microsoft\\Terminal Server Client\\Servers"), MOST.entries)) {
        const as = h.text(h.values(k), "UsernameHint");
        x.event({ t: k.t, kind: "rdp-out", what: "Connected out by Remote Desktop", who: x.who, detail: `To ${k.name}${as ? ", signing in as " + as : ""}. The time is when this computer's entry last changed`, from: x.from(k), host: k.name });
      }
    }
    function shares(x) {
      const h = x.h;
      for (const k of h.subkeys(h.key("Software\\" + RUN + "Explorer\\MountPoints2"), MOST.entries)) {
        if (k.name.startsWith("##")) x.event({ t: k.t, kind: "share", what: "Network share used", who: x.who, path: k.name.replace(/#/g, "\\"), detail: "The time is when the share's entry last changed", from: x.from(k) });
      }
    }

    // Lists with an order but no time each. A row: the title, the key under Software, and how the key keeps its order.
    const byNumber = (pattern) => (h, k, v) => [...v.values()].map((one) => [pattern.exec(one.name), one]).filter(([m]) => m).sort((a, b) => a[0][1] - b[0][1]).map(([, one]) => h.str(one));
    // MRUList is the value names, newest first, a letter each: "cab".
    const byLetters = (h, k, v) => [...h.text(v, "MRUList")].map((letter) => h.text(v, letter).replace(/\\1$/, ""));
    // MRUListEx is the value names as numbers, newest first, ending with -1. Each value starts with its text.
    const byList = (h, k, v) => {
      const order = h.raw(v, "MRUListEx") || [], out = [];
      for (let o = 0; o + 4 <= order.length && out.length < MOST.rows && u32(order, o) !== NONE; o += 4) {
        const d = h.raw(v, String(u32(order, o)));
        let end = 0;
        while (d && end + 1 < d.length && (d[end] || d[end + 1])) end += 2;
        if (d) out.push(wide(d, 0, end));
      }
      return out;
    };
    const inOne = (value) => (h, k, v) => h.strings(v.get(value.toLowerCase()));
    const unescaped = (name) => name.replace(/%([0-9A-F]{2})/gi, (all, hex) => String.fromCharCode(parseInt(hex, 16)));
    // A saved connection is a key. Only where it goes is read, never a saved password.
    const connections = (h, k) => h.subkeys(k, MOST.entries).sort((a, b) => b.t - a.t).map((one) => {
      const v = h.values(one), host = h.text(v, "HostName"), user = h.text(v, "UserName"), port = h.int(v, "PortNumber");
      return { text: unescaped(one.name), note: [(user ? user + "@" : "") + host + (host && port ? ", port " + port : ""), one.t ? "last changed " + stamp(one.t) : ""].filter(Boolean).join("; ") };
    });
    // PuTTY keeps a server's key the first time it connects: "ssh-ed25519@22:fs02.example.org".
    const hostKeys = (h, k, v) => [...new Set([...v.values()].map((one) => { const m = /^[^@]*@(\d+):(.+)$/.exec(one.name); return m ? `${m[2]}, port ${m[1]}` : one.name; }))];
    const EXPLORER = RUN + "Explorer\\";
    const LISTS = [
      ["Typed into the Run box", EXPLORER + "RunMRU", byLetters],
      ["Typed into File Explorer's address bar", EXPLORER + "TypedPaths", byNumber(/^url(\d+)$/i)],
      ["Files opened lately (names only)", EXPLORER + "RecentDocs", byList],
      ["Folders opened lately (names only)", EXPLORER + "RecentDocs\\Folder", byList],
      ["Searched for in File Explorer", EXPLORER + "WordWheelQuery", byList],
      ["Remote Desktop: computers typed in", "Microsoft\\Terminal Server Client\\Default", byNumber(/^MRU(\d+)$/i)],
      ["7-Zip: archives made", "7-Zip\\Compression", inOne("ArcHistory")],
      ["7-Zip: folders unpacked into", "7-Zip\\Extraction", inOne("PathHistory")],
      ["7-Zip: folders copied or moved to", "7-Zip\\FM", inOne("CopyHistory")],
      ["7-Zip: folders looked at", "7-Zip\\FM", inOne("FolderHistory")],
      ["WinRAR: archives opened or made", "WinRAR\\ArcHistory", byNumber(/^(\d+)$/)],
      ["WinRAR: names given to new archives", "WinRAR\\DialogEditHistory\\ArcName", byNumber(/^(\d+)$/)],
      ["WinRAR: folders unpacked into", "WinRAR\\DialogEditHistory\\ExtrPath", byNumber(/^(\d+)$/)],
      ["PuTTY: saved connections", "SimonTatham\\PuTTY\\Sessions", connections],
      ["PuTTY: servers connected to", "SimonTatham\\PuTTY\\SshHostKeys", hostKeys],
      ["WinSCP: saved connections", "Martin Prikryl\\WinSCP 2\\Sessions", connections],
    ];
    function lists(x) {
      for (const [title, place, rows] of LISTS) {
        const k = x.h.key("Software\\" + place);
        const found = k ? rows(x.h, k, x.h.values(k)).filter((row) => row && (row.text || typeof row === "string")).slice(0, MOST.rows) : [];
        if (found.length) x.out.lists.push({ title, who: x.who, from: x.from(k), t: k.t, rows: found });
      }
    }

    // Office keeps its recent documents as "[F00000000][T01DCB2764D5A1E00][O00000000]*C:\a\b.docx": T is a FILETIME.
    function office(x) {
      const h = x.h;
      for (const version of h.subkeys(h.key("Software\\Microsoft\\Office"), 100)) {
        if (!/^\d+\.\d+$/.test(version.name)) continue;
        for (const app of h.subkeys(version, 100)) {
          const places = [h.child(app, "File MRU")].concat(h.subkeys(h.child(app, "User MRU"), 50).map((id) => h.child(id, "File MRU")));
          for (const k of places) for (const v of h.values(k).values()) {
            const m = /^item \d+$/i.test(v.name) ? /\[T([0-9A-F]{8})([0-9A-F]{8})\][^*]*\*(.+)$/i.exec(h.str(v)) : null;
            const t = m ? Math.floor((parseInt(m[1], 16) * 4294967296 + parseInt(m[2], 16)) / 1e7) - 11644473600 : 0;
            if (m) x.event({ t, kind: "opened", what: "Opened in " + app.name, who: x.who, path: m[3], detail: `The time ${app.name} keeps with it in its list of recent documents`, from: x.from(k, v.name) });
          }
        }
      }
    }

    // ---- SAM, UsrClass.dat and Amcache.hve
    // A local account is a key under Names, whose one value has the account's number (RID) as its type, and a
    // key named by that number in hex. Its F value has the times and counts. V has the password hashes among
    // other things, and is never opened. The machine's own SID ends the Account key's V, which has no hashes.
    function accounts(x) {
      const h = x.h, account = h.key("SAM\\Domains\\Account"), users = h.child(account, "Users"), tail = h.raw(h.values(account), "V");
      const at = tail ? tail.length - 24 : -1, machine = at >= 0 && u32(tail, at) === 0x401 && u32(tail, at + 4) === 0x5000000 && u32(tail, at + 8) === 21
        ? `S-1-5-21-${u32(tail, at + 12)}-${u32(tail, at + 16)}-${u32(tail, at + 20)}` : "";
      for (const k of x.some(h.child(users, "Names"), MOST.keys, "local accounts")) {
        const own = h.values(k).get("");
        if (!own) continue;
        const rid = own.type, record = h.child(users, rid.toString(16).toUpperCase().padStart(8, "0")), f = h.raw(h.values(record), "F");
        const has = f && f.length >= 68, signedIn = has ? fileTime(f, 8) : 0, set = has ? fileTime(f, 24) : 0, failed = has ? fileTime(f, 40) : 0, times = has ? u16(f, 66) : 0;
        const off = has && (u16(f, 56) & 1), from = record ? x.from(record, "F") : x.from(k);
        x.out.accounts.push({ sid: machine ? machine + "-" + rid : "", rid, name: k.name, folder: "" });
        x.fact("Local account", `${k.name} (number ${rid})${off ? ", turned off" : ""}: ` + [k.t ? "made " + stamp(k.t) : "", signedIn ? "last signed in " + stamp(signedIn) : has ? "never signed in" : "",
          set ? "password last set " + stamp(set) : "", has ? thousands(times) + (times === 1 ? " sign-in" : " sign-ins") : ""].filter(Boolean).join(", "), from);
        x.event({ t: k.t, kind: "account", what: "Local account made", who: k.name, detail: `Account number ${rid}. The time is when the key with its name last changed`, from: x.from(k) });
        x.event({ t: signedIn, kind: "account", what: "Local account last signed in", who: k.name, detail: thousands(times) + (times === 1 ? " sign-in" : " sign-ins") + " counted", from });
        x.event({ t: set, kind: "account", what: "Local account's password last set", who: k.name, from });
        x.event({ t: failed, kind: "account", what: "Local account's last failed sign-in", who: k.name, from });
      }
    }

    // MuiCache keeps the display name of programs an account has started, as "<path>.FriendlyAppName". No times.
    function muiCache(x) {
      const h = x.h, k = h.key("Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"), found = new Map();
      for (const v of h.values(k).values()) {
        const m = /^([^@].*)\.(FriendlyAppName|ApplicationCompany)$/.exec(v.name), said = m && found.size < MOST.programs ? h.str(v) : "";
        if (said) (found.get(m[1]) || found.set(m[1], []).get(m[1])).push({ label: m[2] === "FriendlyAppName" ? "Name" : "Company", value: said });
      }
      for (const [path, said] of found) x.program({ path, by: "muicache", who: x.who, facts: said, from: x.from(k) });
    }

    // Amcache lists program files Windows has seen, each with a SHA-1 of the file (of its first 31,457,280
    // bytes when it is larger). A file being listed shows it was there, not that it ran.
    function amcacheFiles(x) {
      const h = x.h, top = h.key("Root\\InventoryApplicationFile");
      if (!top && h.key("Root\\File")) x.note("This Amcache is in the older layout (Root\\File), which is not read.");
      for (const k of x.some(top, MOST.programs, "program files")) {
        const v = h.values(k), path = h.text(v, "LowerCaseLongPath"), id = h.text(v, "FileId"), size = h.int(v, "Size") ?? (parseInt(h.text(v, "Size")) || null);
        if (!path) continue;
        const built = h.text(v, "LinkDate"), t = usDate(built), said = [];
        if (/^0000[0-9a-f]{40}$/i.test(id)) said.push({ label: size > 31457280 ? "SHA-1 of its first 30 MB" : "SHA-1", value: id.slice(4).toLowerCase() });
        if (size !== null) said.push({ label: "Size", value: thousands(size) + " bytes" });
        for (const [label, value] of [["Publisher", "Publisher"], ["Product", "ProductName"], ["Version", "Version"]]) if (h.text(v, value)) said.push({ label, value: h.text(v, value) });
        if (built) said.push({ label: "Built, by its own account", value: t ? stamp(t) : built });
        x.program({ path, by: "amcache", first: k.t, facts: said, from: x.from(k) });
      }
    }
    function amcacheApps(x) {
      const h = x.h;
      for (const k of x.some(h.key("Root\\InventoryApplication"), MOST.keys, "installed programs")) {
        const v = h.values(k), name = h.text(v, "Name"), version = h.text(v, "Version"), maker = h.text(v, "Publisher"), source = h.text(v, "Source"), day = usDate(h.text(v, "InstallDate"));
        if (!name) continue;
        const said = [name + (version && !name.includes(version) ? " " + version : ""), maker && "by " + maker, source && "found as " + source].filter(Boolean).join(", ");
        x.event({ t: day || k.t, kind: "installed", what: day ? "Program installed" : "Program listed as installed", path: h.text(v, "RootDirPath"),
          detail: said + (day ? ". The time is the install date Windows worked out, taken as UTC" : ". No install date was kept, so the time is when Windows listed it"), from: x.from(k) });
      }
    }

    // ---- which hive it is, told from the keys it has, and what to read from it
    // The order matters. SYSTEM has a Software key and a Keyboard Layout key of its own, and a real account's
    // hive can have a stray Microsoft\Windows\CurrentVersion beside its Software key, as SOFTWARE does.
    const has = (...paths) => (h) => paths.some((path) => h.key(path));
    const account = (h) => h.key("Software\\Microsoft") && ["Control Panel", "Environment", "AppEvents", "Console", "Keyboard Layout"].some((name) => h.key(name));
    const HIVES = [
      { id: "SYSTEM", is: has("ControlSet001\\Control", "ControlSet001\\Services", "ControlSet002\\Control", "Select"), read: [controlSet, facts, services, usb, bam, shimCache] },
      { id: "SAM", is: has("SAM\\Domains\\Account"), read: [accounts] },
      { id: "SECURITY", is: has("Policy\\PolAdtEv", "Policy\\Secrets") },
      { id: "Amcache.hve", is: has("Root\\InventoryApplicationFile", "Root\\InventoryApplication", "Root\\File", "Root\\Programs"), read: [amcacheFiles, amcacheApps] },
      { id: "SOFTWARE", is: (h) => h.key(CURRENT + "\\ProfileList") || (!account(h) && has(CURRENT, "Microsoft\\Windows\\CurrentVersion")(h)), soft: "",
        read: [facts, profiles, autostarts, winlogon, debuggers, installed, defender, networks] },
      { id: "NTUSER.DAT", is: (h) => account(h) || has("Software\\Microsoft", "Software\\Classes")(h), soft: "Software\\", user: true, read: [autostarts, winlogon, installed, userAssist, rdpOut, shares, lists, office] },
      { id: "UsrClass.dat", is: has("Local Settings"), user: true, read: [muiCache] },
      { id: "BCD", is: (h) => h.key("Objects") && h.key("Description") },
    ];

    function read(bytes, where) {
      const h = parse(bytes), file = where || {};
      if (!h) return null;
      if (h.log) return { what: "Registry transaction log (changes waiting to go into its hive; not read)", records: 0 };
      if (!h.root) throw new Error("This registry hive is damaged: its first key could not be read.");
      const hive = HIVES.find((one) => one.is(h)), records = h.count();
      if (!hive || !hive.read) return { what: hive ? hive.id + " registry hive" : "Registry hive", records };
      // The system's own account has a hive like any other account's, named DEFAULT.
      const called = hive.id === "NTUSER.DAT" && /^default$/i.test(file.name || "") ? "DEFAULT" : hive.id;
      const out = { what: called + " registry hive", records, notes: [], machine: [], accounts: [], events: [], programs: [], lists: [] };
      const text = (s) => typeof s === "string" ? s : "";
      const x = { h, hive: hive.id, soft: hive.soft || "", who: hive.user ? text(file.user) : "", ccs: "", out,
        note: (said) => { if (out.notes.length < 50 && !out.notes.includes(said)) out.notes.push(said); },
        from: (k, value) => called + ", " + k.path + (value ? ", " + value : ""),
        // A key's subkeys, no more than a limit of them, with a note when the hive has more.
        some: (k, most, things) => {
          const all = h.subkeys(k, most + 1);
          if (all.length > most) x.note(`Only the first ${thousands(most)} ${things} were read: the hive has more.`);
          return all.slice(0, most);
        },
        fact: (label, value, from) => { if (out.machine.length < MOST.keys) out.machine.push({ label, value, from }); },
        // An event needs a time: a key whose time cannot be believed gives none.
        event: (e) => {
          if (!sane(e.t)) return 0;
          const { t, kind, what, who, path, command, detail, from, ...more } = e, made = { t, kind, what, who: text(who), path: text(path), detail: text(detail), from, ...more };
          if (command && command !== made.path) made.command = command;
          return out.events.push(made) && 1;
        },
        program: (p) => out.programs.push({ path: p.path, by: p.by, who: text(p.who), first: p.first || 0, last: p.last || 0, count: p.count || 0, facts: p.facts || [], from: p.from, ...(p.modified ? { modified: p.modified } : {}) }) && 1 };
      if (h.dirty) x.note("This hive was not closed cleanly, so its newest changes may be in the .LOG files beside it, which are not read.");
      if (h.short) x.note("The file is shorter than the hive says it is, so what was in the missing part could not be read.");
      for (const part of hive.read) {
        try { part(x); } catch (e) { if (e instanceof RangeError) throw e; x.note("Part of this hive could not be read, and was left out."); }
      }
      if (h.tired()) x.note("Reading stopped early: the hive is damaged, or far larger than a hive should be.");
      if (out.events.length > MOST.events) {
        out.events.sort((a, b) => b.t - a.t);
        x.note(`${thousands(out.events.length - MOST.events)} older events were left out: only the newest ${thousands(MOST.events)} are kept.`);
        out.events.length = MOST.events;
      }
      for (const part of ["notes", "machine", "accounts", "events", "programs", "lists"]) if (!out[part].length) delete out[part];
      return out;
    }
    return { read, parse };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).registry = reader;
})(typeof window !== "undefined" ? window : globalThis);
